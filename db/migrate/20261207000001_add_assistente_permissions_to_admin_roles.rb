# frozen_string_literal: true

# Assistente (DorsalCRM) — concede os recursos `assistente.*` às duas funções
# administrativas do sistema em instalações já inicializadas, que não rodam
# db/seeds/rbac.rb de novo. O super_admin também seria corrigido pelo
# RbacGrantReconciler no boot; o account_owner não, por isso a migração.
# `down` remove só as chaves do recurso `assistente` (o `.` no filtro garante
# que nenhum outro recurso cujo nome comece com "assistente" seja tocado).
class AddAssistentePermissionsToAdminRoles < ActiveRecord::Migration[7.1]
  TARGET_ROLE_KEYS = %w[account_owner super_admin].freeze

  def up
    # Instalações novas rodam isto antes do schema inicial; o seed cobre depois.
    return unless ActiveRecord::Base.connection.table_exists?(:roles)

    # Chaves têm o formato "recurso.acao" (ResourceActionsConfig.permission_key).
    keys = ResourceActionsConfig.all_permission_keys.select { |key| key.start_with?('assistente.') }

    Role.where(key: TARGET_ROLE_KEYS).find_each do |role|
      existing = role.role_permissions_actions.where(permission_key: keys).pluck(:permission_key)
      (keys - existing).each do |key|
        role.role_permissions_actions.create!(permission_key: key)
      end
    end
  end

  def down
    return unless ActiveRecord::Base.connection.table_exists?(:roles)

    RolePermissionsAction.where('permission_key LIKE ?', 'assistente.%').destroy_all
  end
end