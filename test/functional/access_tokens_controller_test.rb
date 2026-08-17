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

class AccessTokensControllerTest < Redmine::ControllerTest
  def setup
    User.current = nil
  end

  def test_index_should_require_admin
    @request.session[:user_id] = 2
    get :index
    assert_response :forbidden
  end

  def test_index_should_require_login
    get :index
    assert_response :redirect
  end

  def test_index_should_list_tokens_across_all_users
    @request.session[:user_id] = 1
    t1 = PersonalAccessToken.create!(:user => User.find(1), :name => 'admin token', :expires_on => 30.days.from_now)
    t2 = PersonalAccessToken.create!(:user => User.find(2), :name => 'jsmith token', :expires_on => 30.days.from_now)

    get :index
    assert_response :success
    assert_select "#access_token_#{t1.id}"
    assert_select "#access_token_#{t2.id}"
  end

  def test_index_should_show_no_data_when_no_tokens
    @request.session[:user_id] = 1
    get :index
    assert_response :success
    assert_select 'p.nodata'
  end

  def test_index_with_login_filter_should_only_show_matching_users_tokens
    @request.session[:user_id] = 1
    admin_token = PersonalAccessToken.create!(:user => User.find(1), :name => 'admin token', :expires_on => 30.days.from_now)
    jsmith_token = PersonalAccessToken.create!(:user => User.find(2), :name => 'jsmith token', :expires_on => 30.days.from_now)

    get :index, :params => {:login => 'jsmith'}
    assert_response :success
    assert_select "#access_token_#{jsmith_token.id}"
    assert_select "#access_token_#{admin_token.id}", :count => 0
  end

  def test_index_with_login_filter_should_show_all_matching_users_tokens
    @request.session[:user_id] = 1
    user3 = User.find(3)
    user3.update_column(:login, 'jsmithers')
    t2 = PersonalAccessToken.create!(:user => User.find(2), :name => 'jsmith token', :expires_on => 30.days.from_now)
    t3 = PersonalAccessToken.create!(:user => user3, :name => 'jsmithers token', :expires_on => 30.days.from_now)

    get :index, :params => {:login => 'jsmith'}
    assert_response :success
    assert_select "#access_token_#{t2.id}"
    assert_select "#access_token_#{t3.id}"
  end

  def test_index_should_sort_by_login_then_by_created_on_descending
    @request.session[:user_id] = 1
    older = PersonalAccessToken.create!(:user => User.find(2), :name => 'older', :expires_on => 30.days.from_now)
    older.update_column(:created_on, 2.days.ago)
    newer = PersonalAccessToken.create!(:user => User.find(2), :name => 'newer', :expires_on => 30.days.from_now)
    admin_token = PersonalAccessToken.create!(:user => User.find(1), :name => 'admin token', :expires_on => 30.days.from_now)

    get :index
    assert_response :success

    ids = css_select('table.access-tokens tbody tr').map {|tr| tr.attr('id')}
    assert_equal [
      "access_token_#{admin_token.id}",
      "access_token_#{newer.id}",
      "access_token_#{older.id}"
    ], ids
  end

  def test_destroy_should_revoke_token
    @request.session[:user_id] = 1
    token = PersonalAccessToken.create!(:user => User.find(2), :name => 'jsmith token', :expires_on => 30.days.from_now)

    assert_no_difference 'PersonalAccessToken.count' do
      delete :destroy, :params => {:id => token.id}
      assert_redirected_to access_tokens_path
    end
    assert token.reload.revoked?
    assert_equal User.find(1), token.revoked_by
  end

  def test_destroy_should_require_admin
    @request.session[:user_id] = 2
    token = PersonalAccessToken.create!(:user => User.find(2), :name => 'jsmith token', :expires_on => 30.days.from_now)

    delete :destroy, :params => {:id => token.id}
    assert_response :forbidden
    assert_not token.reload.revoked?
  end
end
