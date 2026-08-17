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

class PersonalAccessTokensController < ApplicationController
  self.main_menu = false

  before_action :require_login
  before_action :find_personal_access_token, :only => [:destroy]
  before_action :set_user, :only => [:index, :new, :create]

  require_sudo_mode :new, :create, :destroy

  def index
    @tokens = @user.personal_access_tokens.order(:created_on => :desc).to_a
  end

  def new
    @token = @user.personal_access_tokens.build
  end

  def create
    @token = @user.personal_access_tokens.build
    @token.name = params[:personal_access_token][:name]
    @token.expires_on = params[:personal_access_token][:expires_on]
    if @token.save
      render :action => 'create'
    else
      render :action => 'new'
    end
  end

  def destroy
    @token.revoke!(:by => User.current)
    flash[:notice] = l(:notice_access_token_revoked)
    redirect_to personal_access_tokens_path
  end

  private

  def set_user
    @user = User.current
  end

  def find_personal_access_token
    @token = User.current.personal_access_tokens.find(params[:id])
  rescue ActiveRecord::RecordNotFound
    render_404
  end
end
