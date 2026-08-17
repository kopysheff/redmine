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

class PersonalAccessTokensControllerTest < Redmine::ControllerTest
  def setup
    User.current = nil
  end

  def test_index_should_require_login
    get :index
    assert_response :redirect
  end

  def test_index_should_list_current_user_tokens_only
    @request.session[:user_id] = 2
    mine = PersonalAccessToken.create!(:user => User.find(2), :name => 'mine', :expires_on => 30.days.from_now)
    PersonalAccessToken.create!(:user => User.find(1), :name => 'someone elses', :expires_on => 30.days.from_now)

    get :index
    assert_response :success
    assert_select "#personal_access_token_#{mine.id}"
    assert_select '.personal-access-tokens td.name', :text => /someone elses/, :count => 0
  end

  def test_index_should_show_no_data_when_no_tokens
    @request.session[:user_id] = 2
    get :index
    assert_response :success
    assert_select 'p.nodata'
  end

  def test_new
    @request.session[:user_id] = 2
    get :new
    assert_response :success
    assert_select 'input[name=?]', 'personal_access_token[name]'
    assert_select 'input[name=?]', 'personal_access_token[expires_on]'
  end

  def test_create
    @request.session[:user_id] = 2
    assert_difference 'PersonalAccessToken.count' do
      post(
        :create,
        :params => {
          :personal_access_token => {
            :name => 'My CI token',
            :expires_on => 30.days.from_now.to_date.to_s
          }
        }
      )
      assert_response :success
    end
    token = PersonalAccessToken.order(:id => :desc).first
    assert_equal 2, token.user_id
    assert_equal 'My CI token', token.name
  end

  def test_create_should_display_plaintext_value_once
    @request.session[:user_id] = 2
    post(
      :create,
      :params => {
        :personal_access_token => {
          :name => 'My CI token',
          :expires_on => 30.days.from_now.to_date.to_s
        }
      }
    )
    token = PersonalAccessToken.order(:id => :desc).first
    assert_select 'code', :text => token.plaintext_value
  end

  def test_create_with_failure
    @request.session[:user_id] = 2
    assert_no_difference 'PersonalAccessToken.count' do
      post(
        :create,
        :params => {
          :personal_access_token => {
            :name => '',
            :expires_on => 30.days.from_now.to_date.to_s
          }
        }
      )
      assert_response :success
      assert_select_error /Name cannot be blank/i
    end
  end

  def test_create_without_expiration_should_fail
    @request.session[:user_id] = 2
    assert_no_difference 'PersonalAccessToken.count' do
      post(
        :create,
        :params => {
          :personal_access_token => {
            :name => 'My CI token',
            :expires_on => ''
          }
        }
      )
      assert_response :success
    end
  end

  def test_destroy_should_revoke_token
    @request.session[:user_id] = 2
    token = PersonalAccessToken.create!(:user => User.find(2), :name => 'mine', :expires_on => 30.days.from_now)

    assert_no_difference 'PersonalAccessToken.count' do
      delete :destroy, :params => {:id => token.id}
      assert_redirected_to personal_access_tokens_path
    end
    assert token.reload.revoked?
    assert_equal User.find(2), token.revoked_by
  end

  def test_destroy_should_not_allow_revoking_another_users_token
    @request.session[:user_id] = 2
    token = PersonalAccessToken.create!(:user => User.find(1), :name => 'not mine', :expires_on => 30.days.from_now)

    delete :destroy, :params => {:id => token.id}
    assert_response :not_found
    assert_not token.reload.revoked?
  end
end
