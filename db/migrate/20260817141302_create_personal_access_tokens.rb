class CreatePersonalAccessTokens < ActiveRecord::Migration[7.2]
  def change
    create_table :personal_access_tokens do |t|
      t.integer  :user_id,       null: false
      t.string   :name,          null: false
      t.string   :token_digest,  null: false
      t.string   :token_prefix,  null: false
      t.text     :scopes
      t.datetime :expires_on,    null: false
      t.datetime :last_used_on
      t.datetime :revoked_on
      t.integer  :revoked_by_id
      t.datetime :created_on,    null: false
      t.datetime :updated_on,    null: false
    end

    add_index :personal_access_tokens, :token_digest, unique: true, name: 'personal_access_tokens_token_digest'
    add_index :personal_access_tokens, :user_id
    add_index :personal_access_tokens, :expires_on
    add_index :personal_access_tokens, :revoked_on
  end
end
