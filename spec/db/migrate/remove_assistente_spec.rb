# frozen_string_literal: true

require 'rails_helper'
require Rails.root.join('db/migrate/20261214120000_remove_assistente.rb')

# Remoção do módulo Assistente (14/12/2026): valida remoção dos papéis
# `assistente_admin` e `assistente_usuario`, fallback para `agent` apenas
# quando o usuário ficaria sem nenhum papel, remoção de `assistente.*` de
# todos os papéis preservando as demais permissões, idempotência e rollback
# irreversível.
RSpec.describe RemoveAssistente do
  let(:migration) { described_class.new }

  before { load Rails.root.join('db/seeds/rbac.rb') }

  def build_user(name)
    User.create!(
      name: name,
      email: "#{name.parameterize}-#{SecureRandom.hex(4)}@example.com",
      password: 'Str0ng!Passw0rd',
      password_confirmation: 'Str0ng!Passw0rd',
      confirmed_at: Time.current
    )
  end

  def create_assistente_role(key, name)
    Role.create!(
      key: key,
      name: name,
      description: "Papel legado #{key}",
      system: false,
      type: 'user'
    )
  end

  def insert_legacy_permission!(role, permission_key)
    RolePermissionsAction.new(role: role, permission_key: permission_key).save!(validate: false)
  end

  def keys(role)
    role.reload.role_permissions_actions.pluck(:permission_key)
  end

  describe '#up' do
    it 'keeps only agent when a user has assistente_usuario and agent' do
      assistente_usuario = create_assistente_role('assistente_usuario', 'Usuário do Assistente')
      agent_role = Role.find_by!(key: 'agent')
      user = build_user('Usuario Assistente Com Agent')

      UserRole.create!(user: user, role: assistente_usuario)
      UserRole.create!(user: user, role: agent_role)

      migration.up

      expect(user.reload.roles.pluck(:key)).to contain_exactly('agent')
      expect(Role.find_by(key: 'assistente_usuario')).to be_nil
    end

    it 'assigns agent when a user with assistente_admin would be left with no roles' do
      assistente_admin = create_assistente_role('assistente_admin', 'Administrador do Assistente')
      user = build_user('Admin Assistente Sem Outro Papel')

      UserRole.create!(user: user, role: assistente_admin)

      migration.up

      expect(user.reload.roles.pluck(:key)).to contain_exactly('agent')
      expect(Role.find_by(key: 'assistente_admin')).to be_nil
    end

    it 'removes assistente.* permissions from account_owner and super_admin while keeping other permissions' do
      account_owner = Role.find_by!(key: 'account_owner')
      super_admin = Role.find_by!(key: 'super_admin')

      %w[assistente.manage assistente.use assistente.read].each do |key|
        insert_legacy_permission!(account_owner, key)
        insert_legacy_permission!(super_admin, key)
      end

      other_owner_keys = keys(account_owner).reject { |k| k.start_with?('assistente.') }
      other_super_keys = keys(super_admin).reject { |k| k.start_with?('assistente.') }

      migration.up

      expect(keys(account_owner).select { |k| k.start_with?('assistente.') }).to be_empty
      expect(keys(super_admin).select { |k| k.start_with?('assistente.') }).to be_empty
      expect(keys(account_owner)).to match_array(other_owner_keys)
      expect(keys(super_admin)).to match_array(other_super_keys)
    end

    it 'deletes both assistente_admin and assistente_usuario roles' do
      create_assistente_role('assistente_admin', 'Administrador do Assistente')
      create_assistente_role('assistente_usuario', 'Usuário do Assistente')

      migration.up

      expect(Role.where(key: %w[assistente_admin assistente_usuario])).to be_empty
    end

    it 'is idempotent when executed twice' do
      assistente_admin = create_assistente_role('assistente_admin', 'Administrador do Assistente')
      user = build_user('Admin Assistente Idempotencia')
      UserRole.create!(user: user, role: assistente_admin)

      migration.up

      expect { migration.up }.not_to raise_error
      expect(user.reload.roles.pluck(:key)).to contain_exactly('agent')
      expect(Role.where(key: %w[assistente_admin assistente_usuario])).to be_empty
    end

    it 'raises and rolls back everything if agent fallback role is missing' do
      assistente_admin = create_assistente_role('assistente_admin', 'Administrador do Assistente')
      user = build_user('Admin Assistente Sem Agent')
      UserRole.create!(user: user, role: assistente_admin)
      agent = Role.find_by!(key: 'agent')
      agent.role_permissions_actions.delete_all
      agent.user_roles.delete_all
      agent.delete

      expect { migration.up }.to raise_error(RuntimeError, /agent/)
      expect(Role.find_by(key: 'assistente_admin')).not_to be_nil
      expect(user.reload.roles.pluck(:key)).to contain_exactly('assistente_admin')
    end
  end

  describe '#down' do
    it 'raises IrreversibleMigration mentioning the 14/12/2026 backup' do
      expect { migration.down }.to raise_error(ActiveRecord::IrreversibleMigration, %r{14/12/2026})
    end
  end
end
