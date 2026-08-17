# frozen_string_literal: true

# Redmine - project management software
# Copyright (C) 2006-  Jean-Philippe Lang
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.

require_relative '../test_helper'

class PersonalAccessTokenTest < ActiveSupport::TestCase
  fixtures :users

  def setup
    User.current = nil
    @user = User.find(1)
    Setting.pat_max_lifetime_days = '0'
  end

  def new_pat(attrs = {})
    PersonalAccessToken.new({:user => @user, :name => 'My token', :expires_on => 30.days.from_now}.merge(attrs))
  end

  def test_create_should_generate_plaintext_value_digest_and_prefix
    pat = new_pat
    assert pat.save
    assert pat.plaintext_value.present?
    assert pat.plaintext_value.start_with?(PersonalAccessToken::PAT_TOKEN_PREFIX)
    assert_equal 40 + PersonalAccessToken::PAT_TOKEN_PREFIX.length, pat.plaintext_value.length
    assert_equal Digest::SHA256.hexdigest(pat.plaintext_value), pat.token_digest
    assert_equal pat.plaintext_value[0, 16], pat.token_prefix
  end

  def test_create_should_generate_distinct_values
    pat1 = new_pat.tap(&:save!)
    pat2 = new_pat.tap(&:save!)
    assert_not_equal pat1.token_digest, pat2.token_digest
  end

  def test_token_digest_should_be_unique
    Redmine::Utils.stubs(:random_hex).returns('a' * 40)
    pat1 = new_pat
    pat1.save!
    pat2 = new_pat
    assert !pat2.valid?
    assert pat2.errors[:token_digest].present?
  end

  def test_create_should_require_name
    pat = new_pat(:name => '')
    assert !pat.valid?
    assert pat.errors[:name].present?
  end

  def test_create_should_require_expires_on
    pat = new_pat(:expires_on => nil)
    assert !pat.valid?
    assert pat.errors[:expires_on].present?
  end

  def test_create_should_require_expires_on_in_the_future
    pat = new_pat(:expires_on => 1.day.ago)
    assert !pat.valid?
    assert pat.errors[:expires_on].present?
  end

  def test_create_should_respect_max_lifetime_setting
    Setting.pat_max_lifetime_days = '10'
    pat = new_pat(:expires_on => 30.days.from_now)
    assert !pat.valid?
    assert pat.errors[:expires_on].present?
  end

  def test_create_should_allow_expires_on_within_max_lifetime_setting
    Setting.pat_max_lifetime_days = '10'
    pat = new_pat(:expires_on => 5.days.from_now)
    assert pat.valid?
  end

  def test_active_scope_should_only_include_non_expired_non_revoked_tokens
    active = new_pat.tap(&:save!)
    expired = new_pat
    expired.save!
    expired.update_column(:expires_on, 1.day.ago)
    revoked = new_pat.tap(&:save!)
    revoked.revoke!(:by => @user)

    assert_includes PersonalAccessToken.active, active
    assert_not_includes PersonalAccessToken.active, expired
    assert_not_includes PersonalAccessToken.active, revoked
  end

  def test_expired_should_be_true_for_expired_token
    pat = new_pat.tap(&:save!)
    pat.update_column(:expires_on, 1.day.ago)
    assert pat.expired?
    assert !pat.active?
  end

  def test_revoked_should_be_true_after_revoke
    pat = new_pat.tap(&:save!)
    assert !pat.revoked?
    pat.revoke!(:by => @user)
    assert pat.revoked?
    assert_equal @user, pat.revoked_by
    assert !pat.active?
  end

  def test_touch_last_used_should_set_last_used_on_when_nil
    pat = new_pat.tap(&:save!)
    assert_nil pat.last_used_on
    pat.touch_last_used!
    assert pat.reload.last_used_on.present?
  end

  def test_touch_last_used_should_be_throttled
    pat = new_pat.tap(&:save!)
    pat.touch_last_used!
    first = pat.reload.last_used_on
    pat.touch_last_used!
    assert_equal first, pat.reload.last_used_on
  end

  def test_touch_last_used_should_update_after_throttle_window_elapses
    pat = new_pat.tap(&:save!)
    pat.touch_last_used!
    pat.update_column(:last_used_on, (PersonalAccessToken::LAST_USED_THROTTLE + 1.minute).ago)
    pat.touch_last_used!
    assert pat.reload.last_used_on > 1.minute.ago
  end

  def test_find_active_by_plaintext_should_return_matching_active_token
    pat = new_pat.tap(&:save!)
    found = PersonalAccessToken.find_active_by_plaintext(pat.plaintext_value)
    assert_equal pat, found
  end

  def test_find_active_by_plaintext_should_return_nil_for_unknown_value
    assert_nil PersonalAccessToken.find_active_by_plaintext('redmine_pat_doesnotexist')
  end

  def test_find_active_by_plaintext_should_return_nil_for_expired_token
    pat = new_pat.tap(&:save!)
    pat.update_column(:expires_on, 1.day.ago)
    assert_nil PersonalAccessToken.find_active_by_plaintext(pat.plaintext_value)
  end

  def test_find_active_by_plaintext_should_return_nil_for_revoked_token
    pat = new_pat.tap(&:save!)
    pat.revoke!(:by => @user)
    assert_nil PersonalAccessToken.find_active_by_plaintext(pat.plaintext_value)
  end

  def test_create_should_send_security_notification
    ActionMailer::Base.deliveries.clear
    pat = new_pat(:name => 'CI token').tap(&:save!)

    mail = ActionMailer::Base.deliveries.last
    assert_not_nil mail
    assert mail.to.include?(@user.mail)
    assert_mail_body_match I18n.t(:mail_body_security_notification_pat_add, :field => I18n.t(:field_personal_access_token), :value => 'CI token'), mail
    assert_mail_body_match 'http://localhost:3000/my/access_tokens', mail
  end

  def test_revoke_should_send_security_notification
    pat = new_pat(:name => 'CI token').tap(&:save!)
    ActionMailer::Base.deliveries.clear

    pat.revoke!(:by => @user)

    mail = ActionMailer::Base.deliveries.last
    assert_not_nil mail
    assert mail.to.include?(@user.mail)
    assert_mail_body_match I18n.t(:mail_body_security_notification_pat_revoke, :field => I18n.t(:field_personal_access_token), :value => 'CI token'), mail
  end

  def test_admin_revoke_should_notify_token_owner_not_the_admin
    owner = User.find(2)
    admin = User.find(1)
    pat = new_pat(:user => owner, :name => 'CI token').tap(&:save!)
    ActionMailer::Base.deliveries.clear

    # mirrors AccessTokensController#destroy, which revokes as User.current
    User.current = admin
    pat.revoke!(:by => User.current)

    mail = ActionMailer::Base.deliveries.last
    assert_not_nil mail
    assert mail.to.include?(owner.mail)
    assert_not mail.to.include?(admin.mail)
  end

  def test_touch_last_used_should_not_send_security_notification
    pat = new_pat.tap(&:save!)
    ActionMailer::Base.deliveries.clear

    pat.touch_last_used!

    assert_nil ActionMailer::Base.deliveries.last
  end

  def test_destroy_stale_should_remove_tokens_revoked_long_ago
    pat = new_pat.tap(&:save!)
    pat.revoke!(:by => @user)
    pat.update_column(:revoked_on, (PersonalAccessToken::STALE_RETENTION + 1.day).ago)

    assert_difference 'PersonalAccessToken.count', -1 do
      PersonalAccessToken.destroy_stale
    end
    assert_not PersonalAccessToken.exists?(pat.id)
  end

  def test_destroy_stale_should_keep_tokens_revoked_recently
    pat = new_pat.tap(&:save!)
    pat.revoke!(:by => @user)
    pat.update_column(:revoked_on, (PersonalAccessToken::STALE_RETENTION - 1.day).ago)

    assert_no_difference 'PersonalAccessToken.count' do
      PersonalAccessToken.destroy_stale
    end
  end

  def test_destroy_stale_should_remove_tokens_expired_long_ago
    pat = new_pat.tap(&:save!)
    pat.update_column(:expires_on, (PersonalAccessToken::STALE_RETENTION + 1.day).ago)

    assert_difference 'PersonalAccessToken.count', -1 do
      PersonalAccessToken.destroy_stale
    end
    assert_not PersonalAccessToken.exists?(pat.id)
  end

  def test_destroy_stale_should_keep_tokens_expired_recently
    pat = new_pat.tap(&:save!)
    pat.update_column(:expires_on, (PersonalAccessToken::STALE_RETENTION - 1.day).ago)

    assert_no_difference 'PersonalAccessToken.count' do
      PersonalAccessToken.destroy_stale
    end
  end

  def test_destroy_stale_should_keep_active_tokens
    new_pat.tap(&:save!)

    assert_no_difference 'PersonalAccessToken.count' do
      PersonalAccessToken.destroy_stale
    end
  end
end
