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

class AccessTokensController < ApplicationController
  layout 'admin'
  self.main_menu = false

  before_action :require_admin
  before_action :find_personal_access_token, :only => [:destroy]

  require_sudo_mode :destroy

  def index
    scope = PersonalAccessToken.eager_load(:user).order('users.login' => :asc, :created_on => :desc)
    if params[:login].present?
      pattern = "%#{PersonalAccessToken.sanitize_sql_like(params[:login])}%"
      scope = scope.where('LOWER(users.login) LIKE LOWER(?)', pattern)
    end

    @token_count = scope.count
    @token_pages = Paginator.new @token_count, per_page_option, params['page']
    @tokens = scope.limit(@token_pages.per_page).offset(@token_pages.offset).to_a
  end

  def destroy
    @token.revoke!(:by => User.current)
    flash[:notice] = l(:notice_access_token_revoked)
    redirect_to access_tokens_path
  end

  private

  def find_personal_access_token
    @token = PersonalAccessToken.find(params[:id])
  rescue ActiveRecord::RecordNotFound
    render_404
  end
end
