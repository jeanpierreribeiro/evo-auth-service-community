# frozen_string_literal: true

# Assistente fase 3 — decisão 2 do plano (docs/ia/fase-3-tarefas.md):
#
# - cria (se não existir) o papel NÃO de sistema `assistente_admin`
#   ("Administrador do Assistente") com as permissões:
#     * ai_api_keys.read/create/update/delete (cadastrar e gerir as chaves
#       do IA Core a partir da tela do Assistente);
#     * assistente.manage (liberar modelos, definir limites, ver consumo);
#     * assistente.use e assistente.read (o administrador também conversa).
# - dá `assistente.manage` aos papéis de sistema `account_owner` e
#   `super_admin`, que até aqui tinham só `assistente.use/read` (a migração
#   20261207000001 cobriu os recursos então existentes).
#
# Vínculo com conta: a tabela `roles` NÃO tem account_id — os papéis são
# globais à instalação (key único, `type` user|account, `system` boolean) e o
# vínculo conta↔usuário↔papel vive em user_roles/accounts. Por isso o papel
# novo é criado UMA vez, não por conta. É o mesmo formato dos papéis de
# fábrica; a diferença é `system: false`, para o dono da conta poder dar o
# papel a quem quiser e removê-lo depois (roles_controller).
#
# Molde: 20260815120001 (SELECT-before-INSERT, no-op se o papel não existir)
# e 20261207000001 (chaves "recurso.acao", idempotente).
#
# `down`:
# - retira `assistente.manage` de account_owner/super_admin;
# - no papel `assistente_admin`: se não tiver usuários, remove o papel (e as
#   permissões vão junto, dependent: :destroy); se tiver usuários, mantém o
#   papel e remove só as permissões. Escolha documentada: apagar um papel em
#   uso é irreversível e deixaria os usuários sem papel (Role#can_be_deleted?
#   já trata esse caso como "não pode excluir"); um papel sem permissões não
#   concede nada, e o dono da conta pode removê-lo pela tela quando quiser.
class CreateAssistenteAdminRole < ActiveRecord::Migration[7.1]
  ROLE_KEY = 'assistente_admin'
  ROLE_NAME = 'Administrador do Assistente'
  ROLE_DESCRIPTION = 'Administra o Assistente: modelos liberados, limites e consumo'

  # Permissões do papel novo. `assistente.manage` é a chave nova da fase 3;
  # as demais já existem no catálogo desde a fase 1 / Auth 20260815120001.
  ADMIN_PERMISSIONS = %w[
    ai_api_keys.read
    ai_api_keys.create
    ai_api_keys.update
    ai_api_keys.delete
    assistente.manage
    assistente.use
    assistente.read
  ].freeze

  MANAGE_KEY = 'assistente.manage'

  # Papéis de sistema que também ganham `assistente.manage` (decisão 2).
  ADMIN_TARGET_ROLE_KEYS = %w[account_owner super_admin].freeze

  def up
    # Instalações novas rodam isto antes do schema inicial; o seed cobre depois.
    return unless ActiveRecord::Base.connection.table_exists?(:roles)

    create_admin_role
    grant_manage_to_admin_roles
  end

  def down
    return unless ActiveRecord::Base.connection.table_exists?(:roles)

    Role.where(key: ADMIN_TARGET_ROLE_KEYS).find_each do |role|
      role.role_permissions_actions.where(permission_key: MANAGE_KEY).destroy_all
    end

    admin_role = Role.find_by(key: ROLE_KEY)
    return unless admin_role

    if admin_role.user_roles.exists?
      # Papel em uso: mantém-se, sem as permissões que esta migração deu.
      admin_role.role_permissions_actions.where(permission_key: ADMIN_PERMISSIONS).destroy_all
    else
      admin_role.destroy!
    end
  end

  private

  def create_admin_role
    role = Role.find_by(key: ROLE_KEY)
    return if role

    role = Role.create!(
      key: ROLE_KEY,
      name: ROLE_NAME,
      description: ROLE_DESCRIPTION,
      system: false,
      type: 'user'
    )
    ADMIN_PERMISSIONS.each do |key|
      # Assistente removido em 14/12/2026 (20261214120000_remove_assistente):
      # chaves fora do catálogo são puladas, para a migração continuar rodando num banco limpo.
      next unless ResourceActionsConfig.valid_permission?(key)
      next if role.role_permissions_actions.exists?(permission_key: key)

      role.role_permissions_actions.create!(permission_key: key)
    end
  end

  def grant_manage_to_admin_roles
    # Assistente removido em 14/12/2026 (20261214120000_remove_assistente):
    # chaves fora do catálogo são puladas, para a migração continuar rodando num banco limpo.
    return unless ResourceActionsConfig.valid_permission?(MANAGE_KEY)

    ADMIN_TARGET_ROLE_KEYS.each do |role_key|
      role = Role.find_by(key: role_key)
      next unless role
      next if role.role_permissions_actions.exists?(permission_key: MANAGE_KEY)

      role.role_permissions_actions.create!(permission_key: MANAGE_KEY)
    end
  end
end