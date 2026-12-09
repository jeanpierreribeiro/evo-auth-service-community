# frozen_string_literal: true

require 'rails_helper'
require Rails.root.join('db/migrate/20261208120000_create_assistente_admin_role.rb')

# Assistente fase 3 (decisão 2 do plano): a migração cria o papel não de
# sistema `assistente_admin` com as chaves do cadastro de IA e `assistente.*`,
# e dá `assistente.manage` a account_owner/super_admin em instalações já
# inicializadas. Pins: forma do papel novo, idempotência (sem duplicar nem
# recriar), o down que apaga o papel vazio e preserva o papel em uso.
RSpec.describe CreateAssistenteAdminRole do
  let(:migration) { described_class.new }

  before { load Rails.root.join('db/seeds/rbac.rb') }

  def admin_role
    Role.find_by(key: 'assistente_admin')
  end

  def keys(role)
    role.reload.role_permissions_actions.pluck(:permission_key)
  end

  def build_user(name)
    user = User.create!(
      name: name, email: "#{name.parameterize}-#{SecureRandom.hex(4)}@example.com",
      password: 'Str0ng!Passw0rd', password_confirmation: 'Str0ng!Passw0rd', confirmed_at: Time.current
    )
    user
  end

  describe '#up' do
    it 'creates the non-system role with the exact name and the seven permissions' do
      migration.up

      role = admin_role
      expect(role).not_to be_nil
      expect(role.name).to eq('Administrador do Assistente')
      expect(role.system).to eq(false)
      expect(role.type).to eq('user')
      expect(keys(role)).to contain_exactly(
        'ai_api_keys.read', 'ai_api_keys.create', 'ai_api_keys.update', 'ai_api_keys.delete',
        'assistente.manage', 'assistente.use', 'assistente.read'
      )
    end

    it 'is idempotent — a second run neither recreates the role nor duplicates keys' do
      migration.up
      first_id = admin_role.id

      expect { migration.up }.not_to raise_error

      expect(admin_role.id).to eq(first_id)
      expect(Role.where(key: 'assistente_admin').count).to eq(1)
      expect(keys(admin_role)).to eq(keys(admin_role).uniq)
    end

    it 'grants assistente.manage to account_owner and super_admin' do
      migration.up

      expect(keys(Role.find_by!(key: 'account_owner'))).to include('assistente.manage')
      expect(keys(Role.find_by!(key: 'super_admin'))).to include('assistente.manage')
    end

    it 'does not duplicate assistente.manage when the admin roles already hold it' do
      %w[account_owner super_admin].each do |role_key|
        role = Role.find_by!(key: role_key)
        next if role.role_permissions_actions.exists?(permission_key: 'assistente.manage')

        role.role_permissions_actions.create!(permission_key: 'assistente.manage')
      end

      migration.up

      expect(keys(Role.find_by!(key: 'account_owner')).count('assistente.manage')).to eq(1)
      expect(keys(Role.find_by!(key: 'super_admin')).count('assistente.manage')).to eq(1)
    end

    it 'is a no-op for the admin-role grants when a target role is missing' do
      Role.where(key: 'super_admin').destroy_all

      expect { migration.up }.not_to raise_error
      expect(admin_role).not_to be_nil
    end
  end

  describe '#down' do
    it 'removes assistente.manage from the system admin roles' do
      migration.up
      migration.down

      expect(keys(Role.find_by!(key: 'account_owner'))).not_to include('assistente.manage')
      expect(keys(Role.find_by!(key: 'super_admin'))).not_to include('assistente.manage')
      # O resto do catálogo fica intacto (a migração não é um reset).
      expect(keys(Role.find_by!(key: 'account_owner'))).to include('assistente.use')
    end

    it 'deletes the role outright when it has no users' do
      migration.up

      migration.down

      expect(admin_role).to be_nil
    end

    it 'keeps the role (stripped of its permissions) when users still hold it' do
      migration.up
      user = build_user('Admin Do Assistente')
      UserRole.create!(user: user, role: admin_role)

      migration.down

      role = admin_role
      expect(role).not_to be_nil
      expect(keys(role)).to be_empty
      expect(user.reload.roles).to include(role)
    end
  end
end