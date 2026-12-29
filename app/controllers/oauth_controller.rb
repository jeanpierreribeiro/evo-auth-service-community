class OauthController < ApplicationController
  include Doorkeeper::Rails::Helpers
  before_action :doorkeeper_authorize!, only: [:token_info]

  def callback
    # Callback para aplicações OAuth após autorização
    if params[:error]
      render_oauth_error
    elsif params[:code]
      render_oauth_success
    else
      render_oauth_fallback
    end
  end

  def token_info
    render json: {
      resource_owner_id: doorkeeper_token.resource_owner_id,
      scopes: doorkeeper_token.scopes,
      expires_in: doorkeeper_token.expires_in_seconds,
      application: {
        uid: doorkeeper_token.application.uid,
        name: doorkeeper_token.application.name
      }
    }
  end

  # RFC 8414 - OAuth 2.0 Authorization Server Metadata
  def oauth_metadata
    backend_url = request.base_url
    frontend_url = ENV.fetch('FRONTEND_URL', 'http://localhost:5173')

    render json: {
      issuer: backend_url,
      authorization_endpoint: "#{backend_url}/oauth/authorize",
      token_endpoint: "#{backend_url}/oauth/token",
      revocation_endpoint: "#{backend_url}/oauth/revoke",
      introspection_endpoint: "#{backend_url}/oauth/introspect",
      userinfo_endpoint: "#{backend_url}/oauth/token_info",
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      scopes_supported: doorkeeper_scopes,
      token_endpoint_auth_methods_supported: ['client_secret_post', 'client_secret_basic'],
      service_documentation: "#{backend_url}/docs/oauth-provider-guide",
      ui_locales_supported: ['en', 'pt-BR', 'es'],
      op_policy_uri: "#{frontend_url}/privacy",
      op_tos_uri: "#{frontend_url}/terms",
      evolution_extensions: {
        api_base_url: "#{backend_url}/api/v1",
        frontend_base_url: frontend_url,
        authorization_ui: "#{frontend_url}/oauth/authorize",
        oauth_callback_ui: "#{frontend_url}/oauth/callback"
      }
    }
  end

  # RFC 8707 - OAuth 2.0 Resource Registration
  def oauth_protected_resource
    backend_url = request.base_url

    render json: {
      resource: backend_url,
      authorization_servers: [backend_url],
      scopes_supported: doorkeeper_scopes,
      bearer_methods_supported: ['header', 'query'],
      resource_documentation: "#{backend_url}/api/docs",
      protected_resources: [
        {
          resource: "#{backend_url}/api/v1",
          scopes: doorkeeper_scopes,
          description: "Evo Auth Service API"
        },
        {
          resource: "#{backend_url}/mcp",
          scopes: doorkeeper_scopes,
          description: "MCP Server Endpoints",
          bearer_methods_supported: ['header', 'query']
        }
      ],
      evolution_extensions: {
        api_base_url: "#{backend_url}/api/v1",
        mcp_endpoint: "#{backend_url}/mcp/sse",
        mcp_transport: 'sse',
        mcp_version: '1.0.0',
        mcp_authentication_note: "For SSE connections, use ?access_token=<token> query parameter if Authorization header is not supported by proxy"
      }
    }
  end

  private

  def render_oauth_error
    render json: {
      error: params[:error],
      error_description: params[:error_description]
    }, status: :bad_request
  end

  def render_oauth_success
    render json: {
      code: params[:code],
      state: params[:state]
    }
  end

  def render_oauth_fallback
    render json: {
      message: 'OAuth callback received',
      params: params.except(:controller, :action)
    }
  end

  private

  def doorkeeper_scopes
    Doorkeeper.configuration.scopes.all.map(&:to_s)
  end
end
