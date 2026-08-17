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

require_relative '../../test_helper'

class Redmine::ApiTest::PersonalAccessTokensTest < Redmine::ApiTest::Base
  def setup
    super
    @user = User.find(2)
    @pat = PersonalAccessToken.create!(:user => @user, :name => 'CI token', :expires_on => 30.days.from_now)
  end

  def teardown
    super
    User.current = nil
  end

  def test_valid_personal_access_token_should_authenticate_via_header
    get '/users/current.json', :headers => {'X-Redmine-API-Key' => @pat.plaintext_value}
    assert_response :ok
    assert_equal @user.id, response.parsed_body['user']['id']
  end

  def test_valid_personal_access_token_should_authenticate_via_key_parameter
    get "/users/current.json?key=#{@pat.plaintext_value}"
    assert_response :ok
    assert_equal @user.id, response.parsed_body['user']['id']
  end

  def test_valid_personal_access_token_should_set_current_personal_access_token_on_user
    # ActiveSupport::CurrentAttributes (User.current) is reset by the Rails
    # executor once the request completes, so the assignment made inside
    # find_current_user can only be observed while the request is in flight.
    User.any_instance.expects(:current_personal_access_token=).with(@pat)
    get '/users/current.json', :headers => {'X-Redmine-API-Key' => @pat.plaintext_value}
    assert_response :ok
  end

  def test_valid_personal_access_token_should_update_last_used_on
    assert_nil @pat.last_used_on
    get '/users/current.json', :headers => {'X-Redmine-API-Key' => @pat.plaintext_value}
    assert_response :ok
    assert @pat.reload.last_used_on.present?
  end

  def test_expired_personal_access_token_should_be_rejected
    @pat.update_column(:expires_on, 1.day.ago)
    get '/users/current.json', :headers => {'X-Redmine-API-Key' => @pat.plaintext_value}
    assert_response :unauthorized
  end

  def test_revoked_personal_access_token_should_be_rejected
    @pat.revoke!(:by => @user)
    get '/users/current.json', :headers => {'X-Redmine-API-Key' => @pat.plaintext_value}
    assert_response :unauthorized
  end

  def test_unknown_pat_shaped_key_should_be_rejected_without_falling_back_to_legacy_key
    fake_value = PersonalAccessToken::PAT_TOKEN_PREFIX + ('0' * 40)
    User.find_by_api_key(@user.api_key) # sanity: legacy key exists but must not be consulted
    get '/users/current.json', :headers => {'X-Redmine-API-Key' => fake_value}
    assert_response :unauthorized
  end

  def test_legacy_api_key_should_still_authenticate_unchanged
    User.any_instance.expects(:current_personal_access_token=).never
    get '/users/current.json', :headers => {'X-Redmine-API-Key' => @user.api_key}
    assert_response :ok
    assert_equal @user.id, response.parsed_body['user']['id']
  end

  def test_inactive_user_personal_access_token_should_be_rejected
    @user.update_column(:status, User::STATUS_LOCKED)
    get '/users/current.json', :headers => {'X-Redmine-API-Key' => @pat.plaintext_value}
    assert_response :unauthorized
  end
end
