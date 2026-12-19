# frozen_string_literal: true

require 'rails_helper'
require Rails.root.join('db/migrate/20261219120000_add_helpers_permissions.rb')

# HC5 — migração que concede `helpers.use`/`helpers.manage` aos papéis
# administrativos e `helpers.use` ao papel básico `agent`, de forma idempotente
# e reversível sem tocar nas demais permissões.
RSpec.describe AddHelpersPermissions do
  let(:migration) { described_class.new }
  let(:admin_keys) { %w[helpers.use helpers.manage] }
  let(:helper_keys) { %w[helpers.use helpers.manage] }

  before do
    load Rails.root.join('db/seeds/rbac.rb')
    RolePermissionsAction.where(permission_key: helper_keys).destroy_all
  end

  def keys(role_key)
    Role.find_by!(key: role_key).role_permissions_actions.pluck(:permission_key)
  end

  def create_role(key, name)
    Role.create!(
      key: key,
      name: name,
      description: "Papel #{key}",
      system: false,
      type: 'user'
    )
  end

  describe '#up' do
    it 'grants helpers.use and helpers.manage to account_owner and super_admin' do
      migration.up

      %w[account_owner super_admin].each do |role_key|
        expect(keys(role_key)).to include(*admin_keys)
      end
    end

    it 'grants helpers.use and helpers.manage to administrator when the role exists' do
      create_role('administrator', 'Administrator')

      migration.up

      expect(keys('administrator')).to include(*admin_keys)
    end

    it 'grants helpers.use to agent and does not grant helpers.manage' do
      migration.up

      expect(keys('agent')).to include('helpers.use')
      expect(keys('agent')).not_to include('helpers.manage')
    end

    it 'does not grant helpers permissions to a custom role' do
      custom = create_role('custom_no_helpers', 'Custom No Helpers')
      custom.role_permissions_actions.create!(permission_key: 'conversations.read')

      migration.up

      expect(keys(custom.key)).not_to include(*helper_keys)
      expect(keys(custom.key)).to include('conversations.read')
    end

    it 'is idempotent when executed twice' do
      migration.up

      expect { migration.up }.not_to raise_error
      expect(keys('account_owner').count('helpers.use')).to eq(1)
      expect(keys('account_owner').count('helpers.manage')).to eq(1)
      expect(keys('super_admin').count('helpers.use')).to eq(1)
      expect(keys('agent').count('helpers.use')).to eq(1)
      expect(keys('agent').count('helpers.manage')).to eq(0)
    end
  end

  describe '#down' do
    it 'removes only helpers.use and helpers.manage while keeping other permissions' do
      migration.up
      custom = create_role('custom_helpers_down', 'Custom Helpers Down')
      custom.role_permissions_actions.create!(permission_key: 'helpers.use')
      custom.role_permissions_actions.create!(permission_key: 'conversations.read')

      owner_other_keys = keys('account_owner') - helper_keys
      custom_other_keys = keys(custom.key) - helper_keys
      expect(owner_other_keys).not_to be_empty
      expect(custom_other_keys).to eq(['conversations.read'])

      migration.down

      expect(RolePermissionsAction.where(permission_key: helper_keys)).to be_empty
      expect(keys('account_owner')).to match_array(owner_other_keys)
      expect(keys('agent')).not_to include(*helper_keys)
      expect(keys(custom.key)).to match_array(custom_other_keys)
    end
  end
end
