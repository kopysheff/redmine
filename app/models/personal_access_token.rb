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

class PersonalAccessToken < ApplicationRecord
  PAT_TOKEN_PREFIX = 'redmine_pat_'
  LAST_USED_THROTTLE = 15.minutes
  STALE_RETENTION = 90.days

  belongs_to :user
  belongs_to :revoked_by, class_name: 'User', optional: true

  before_validation :generate_token, :on => :create

  validates_presence_of :name, :expires_on
  validates_length_of :name, :maximum => 255
  validates_uniqueness_of :token_digest
  validate :validate_expires_on

  after_create_commit :deliver_security_notification_create
  after_update_commit :deliver_security_notification_revoke, :if => :saved_change_to_revoked_on?

  attr_reader :plaintext_value

  scope :active, -> {where(:revoked_on => nil).where.not(:expires_on => ..Time.current)}
  scope :expired, -> {where(:expires_on => ..Time.current)}
  scope :revoked, -> {where.not(:revoked_on => nil)}

  def expired?
    expires_on.present? && expires_on <= Time.current
  end

  def revoked?
    revoked_on.present?
  end

  def active?
    !expired? && !revoked?
  end

  def revoke!(by:)
    update(:revoked_on => Time.current, :revoked_by => by)
  end

  def touch_last_used!
    if last_used_on.nil? || last_used_on < LAST_USED_THROTTLE.ago
      update_column(:last_used_on, Time.current)
    end
  end

  def to_s
    "#{name} (#{token_prefix}...)"
  end

  def self.find_active_by_plaintext(raw_value)
    digest = digest_for(raw_value)
    active.find_by(:token_digest => digest)
  end

  def self.digest_for(raw_value)
    Digest::SHA256.hexdigest(raw_value.to_s)
  end

  # Removes personal access tokens revoked or expired long enough ago that
  # they no longer need to be kept around for audit purposes
  def self.destroy_stale
    where(:revoked_on => ..STALE_RETENTION.ago).or(where(:expires_on => ..STALE_RETENTION.ago)).delete_all
  end

  private

  def generate_token
    raw_value = PAT_TOKEN_PREFIX + Redmine::Utils.random_hex(20)
    self.token_digest = self.class.digest_for(raw_value)
    self.token_prefix = raw_value[0, 16]
    @plaintext_value = raw_value
  end

  def validate_expires_on
    return if expires_on.blank?

    if expires_on <= Time.current
      errors.add(:expires_on, :not_a_date) if new_record?
    end

    max_lifetime_days = Setting.pat_max_lifetime_days.to_i
    if max_lifetime_days > 0 && expires_on > max_lifetime_days.days.from_now
      errors.add(:expires_on, :too_far_in_future, :count => max_lifetime_days)
    end
  end

  # send a security notification to the user that a new personal access token was created
  def deliver_security_notification_create
    deliver_security_notification(:mail_body_security_notification_pat_add)
  end

  # send a security notification to the user that a personal access token was revoked
  def deliver_security_notification_revoke
    deliver_security_notification(:mail_body_security_notification_pat_revoke)
  end

  def deliver_security_notification(message)
    Mailer.deliver_security_notification(
      user,
      User.current,
      :message => message,
      :field => :field_personal_access_token,
      :value => name,
      :title => :label_my_account,
      :url => {:controller => 'personal_access_tokens', :action => 'index'}
    )
  end
end
