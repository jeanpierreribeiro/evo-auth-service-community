# frozen_string_literal: true

# Ajudantes (HC5) — concede o recurso `helpers` aos papéis de administrador
# (account_owner, super_admin e administrator) e `helpers.use` ao papel básico
# `agent` em instalações já inicializadas, que não rodam db/seeds/rbac.rb de
# novo. `down` remove só `helpers.use` e `helpers.manage`, preservando as demais
# permissões dos papéis.
class AddHelpersPermissions < ActiveRecord::Migration[7.1]
  ADMIN_ROLE_KEYS = %w[account_owner super_admin administrator].freeze
  USER_ROLE_KEY = 'agent'
  ADMIN_PERMISSION_KEYS = %w[helpers.use helpers.manage].freeze
  USER_PERMISSION_KEYS = %w[helpers.use].freeze

  def up
    # Instalações novas rodam isto antes do schema inicial; o seed cobre depois.
    return unless ActiveRecord::Base.connection.table_exists?(:roles)

    admin_keys = ADMIN_PERMISSION_KEYS.select { |key| ResourceActionsConfig.valid_permission?(key) }
    user_keys = USER_PERMISSION_KEYS.select { |key| ResourceActionsConfig.valid_permission?(key) }

    Role.where(key: ADMIN_ROLE_KEYS).find_each do |role|
      admin_keys.each do |key|
        role.role_permissions_actions.find_or_create_by!(permission_key: key)
      end
    end

    agent = Role.find_by(key: USER_ROLE_KEY)
    return unless agent

    user_keys.each do |key|
      agent.role_permissions_actions.find_or_create_by!(permission_key: key)
    end
  end

  def down
    return unless ActiveRecord::Base.connection.table_exists?(:roles)

    RolePermissionsAction.where(permission_key: %w[helpers.use helpers.manage]).destroy_all
  end
end
