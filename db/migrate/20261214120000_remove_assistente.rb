# frozen_string_literal: true

# Remoção do módulo Assistente (14/12/2026):
# - As migrações 20261207000001 e 20261208120000 permanecem para manter o
#   histórico íntegro.
# - Os papéis `assistente_admin` e `assistente_usuario` são removidos; seus
#   vínculos em `user_roles` são apagados antes da exclusão dos papéis.
# - Por que `agent` é o papel de volta: os vínculos em `user_roles` são
#   múltiplos e não há registro de qual papel o usuário tinha antes de receber
#   um papel do Assistente. Quem já possui outro papel fica apenas com ele;
#   quem ficaria sem nenhum papel recebe `agent` (papel comum sem privilégios).
# - Todas as permissões `assistente.%` são removidas de todos os papéis (o `.`
#   garante que nenhum outro recurso cujo nome comece com "assistente" seja
#   tocado, como na migração 20261207000001).
class RemoveAssistente < ActiveRecord::Migration[7.1]
  TARGET_ROLE_KEYS = %w[assistente_admin assistente_usuario].freeze
  FALLBACK_ROLE_KEY = 'agent'

  def up
    return unless ActiveRecord::Base.connection.table_exists?(:roles)

    ActiveRecord::Base.transaction do
      Role.where(key: TARGET_ROLE_KEYS).find_each do |role|
        role.user_roles.includes(:user).find_each do |user_role|
          user = user_role.user
          user_role.destroy!

          next if UserRole.where(user_id: user.id).exists?

          agent_role = Role.find_by(key: FALLBACK_ROLE_KEY)
          raise "Papel '#{FALLBACK_ROLE_KEY}' não encontrado para reatribuir usuário #{user.id}" unless agent_role

          UserRole.create!(user: user, role: agent_role)
        end

        role.destroy!
      end

      RolePermissionsAction.where('permission_key LIKE ?', 'assistente.%').destroy_all
    end
  end

  def down
    raise ActiveRecord::IrreversibleMigration,
          'Remoção do módulo Assistente é irreversível; os dados estão na cópia de segurança de 14/12/2026.'
  end
end
