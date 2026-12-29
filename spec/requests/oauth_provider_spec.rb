# frozen_string_literal: true

require 'rails_helper'

RSpec.describe 'OAuth provider', type: :request do
  let(:password) { 'Valid1!Pass' }
  let(:user) do
    User.create!(name: 'OAuth User', email: "oauth-#{SecureRandom.hex(5)}@example.com",
                 password: password, password_confirmation: password, confirmed_at: Time.current,
                 otp_required_for_login: true, mfa_method: :totp, mfa_confirmed_at: Time.current)
  end
  let(:external_app) do
    OauthApplication.create!(name: 'External App', uid: "external-#{SecureRandom.hex(5)}",
                             secret: SecureRandom.hex(24), redirect_uri: 'https://client.example/callback',
                             scopes: 'read write', confidential: true, trusted: false)
  end
  let(:session_app) do
    OauthApplication.create!(name: AuthHelper::OAUTH_CONFIG[:name], uid: AuthHelper::OAUTH_CONFIG[:uid],
                             secret: SecureRandom.hex(24), redirect_uri: 'urn:ietf:wg:oauth:2.0:oob',
                             scopes: 'read write', confidential: true, trusted: true)
  end
  let(:session_token) do
    Doorkeeper::AccessToken.create!(application: session_app, resource_owner_id: user.id,
                                    expires_in: 3600, scopes: 'read write')
  end
  let(:auth_headers) { { 'Authorization' => "Bearer #{session_token.token}", 'Host' => 'localhost' } }
  let(:authorization_params) do
    { client_id: external_app.uid, redirect_uri: 'https://client.example/callback', response_type: 'code',
      scope: 'read', state: 'a+b' }
  end

  it 'rejects password and client credentials grants' do
    user.generate_otp_secret!
    expect(user.reload.mfa_enabled?).to be(true)
    expect(user.totp_enabled?).to be(true)
    %w[password client_credentials].each do |grant_type|
      post '/oauth/token', params: { grant_type: grant_type, client_id: external_app.uid, client_secret: external_app.secret,
                                     username: user.email, password: password }
      expect(response).to have_http_status(:bad_request)
      expect(JSON.parse(response.body)['error']).to eq('unsupported_grant_type')
    end
  end

  it 'returns 404 for dynamic client registration' do
    post '/oauth/register', params: { client_name: 'Unexpected' }
    expect(response).to have_http_status(:not_found)
  end

  it 'redirects to the frontend while preserving the encoded query string' do
    get '/oauth/authorize?client_id=x&state=a%2Bb&scope=read'
    expect(response).to have_http_status(:redirect)
    expect(response.location).to end_with('/oauth/authorize?client_id=x&state=a%2Bb&scope=read')
  end

  it 'does not append a question mark when the authorization query is empty' do
    get '/oauth/authorize'
    expect(response.location).to end_with('/oauth/authorize')
  end

  it 'validates a request without creating an authorization grant' do
    expect do
      get '/api/v1/auth/oauth_authorization', params: authorization_params, headers: auth_headers
    end.not_to change(Doorkeeper::AccessGrant, :count)
    expect(response).to have_http_status(:ok)
    expect(JSON.parse(response.body).dig('data', 'application_name')).to eq(external_app.name)
  end

  it 'rejects invalid authorization requests with 422' do
    requests = [
      [{ client_id: 'missing', redirect_uri: 'https://client.example/callback', response_type: 'code' }, 'client'],
      [{ redirect_uri: 'https://wrong.example/callback' }, 'redirect'],
      [{ scope: 'not-a-scope' }, 'scope'],
      [{ response_type: 'token' }, 'response'],
      [{ response_mode: 'fragment' }, 'response_mode'],
      [{ response_mode: 'form_post' }, 'response_mode'],
      [{ redirect_uri: 'https://client.example/callback-extra' }, 'redirect'],
      [{ redirect_uri: 'https://client.example/callback?extra=1' }, 'redirect'],
      [{ redirect_uri: 'https://[invalid' }, 'redirect'],
      [{ client_id: ['unexpected'] }, 'parameter'],
      [{ client_id: { id: 'unexpected' } }, 'parameter'],
      [{ redirect_uri: { url: 'https://client.example/callback' } }, 'parameter'],
      [{ code_challenge: 'challenge', code_challenge_method: 'S256' }, 'pkce'],
      [{ redirect_uri: 'urn:ietf:wg:oauth:2.0:oob' }, 'out_of_band']
    ]

    requests.each do |overrides, _reason|
      get '/api/v1/auth/oauth_authorization', params: authorization_params.merge(overrides), headers: auth_headers
      expect(response).to have_http_status(:unprocessable_entity)
      error = JSON.parse(response.body).fetch('error')
      expect(error['code']).to eq('INVALID_AUTHORIZATION_REQUEST')
      expect(error.dig('details', 'reason')).to be_present
    end

    %w[javascript data vbscript file blob].each do |scheme|
      uri = "#{scheme}:alert(1)"
      external_app.update_column(:redirect_uri, uri)
      get '/api/v1/auth/oauth_authorization', params: authorization_params.merge(redirect_uri: uri), headers: auth_headers
      expect(response).to have_http_status(:unprocessable_entity)
      expect(JSON.parse(response.body).dig('error', 'details', 'reason')).to eq('unsafe_redirect_uri_scheme')
    end
  end

  it 'rejects public and internal applications' do
    public_app = OauthApplication.create!(name: 'Public', uid: "public-#{SecureRandom.hex(4)}", secret: SecureRandom.hex(24),
                                          redirect_uri: 'https://public.example/callback', scopes: 'read',
                                          confidential: false, trusted: false)
    internal = session_app
    internal.update_column(:redirect_uri, 'https://internal.example/callback')
    [
      { client_id: public_app.uid, redirect_uri: public_app.redirect_uri },
      { client_id: internal.uid, redirect_uri: internal.redirect_uri }
    ].each do |overrides|
      get '/api/v1/auth/oauth_authorization',
          params: authorization_params.merge(overrides), headers: auth_headers
      expect(response).to have_http_status(:unprocessable_entity)
    end
  end

  it 'requires the internal bearer session token' do
    get '/api/v1/auth/oauth_authorization', params: authorization_params, headers: { 'Host' => 'localhost' }
    expect(response).to have_http_status(:unauthorized)

    post '/api/v1/auth/oauth_authorization', params: authorization_params, headers: auth_headers
    expect(response).to have_http_status(:created)
    code = Rack::Utils.parse_query(URI.parse(JSON.parse(response.body).dig('data', 'redirect_to')).query).fetch('code')
    post '/oauth/token', params: { grant_type: 'authorization_code', code: code, client_id: external_app.uid,
                                  client_secret: external_app.secret, redirect_uri: external_app.redirect_uri }
    expect(response).to have_http_status(:ok)
    external_token = JSON.parse(response.body).fetch('access_token')
    get '/api/v1/auth/oauth_authorization', params: authorization_params,
        headers: { 'Authorization' => "Bearer #{external_token}", 'Host' => 'localhost' }
    expect(response).to have_http_status(:forbidden)
    expect(JSON.parse(response.body).dig('error', 'code')).to eq('SESSION_REQUIRED')

    api_token = AccessToken.create!(owner: user, name: 'oauth-spec', scopes: 'default')
    get '/api/v1/auth/oauth_authorization', params: authorization_params,
        headers: { 'api_access_token' => api_token.token, 'Host' => 'localhost' }
    expect(response).to have_http_status(:forbidden)
    expect(JSON.parse(response.body).dig('error', 'code')).to eq('SESSION_REQUIRED')
  end

  it 'accepts the session again on a cache hit' do
    cache = ActiveSupport::Cache::MemoryStore.new
    allow(Rails).to receive(:cache).and_return(cache)
    2.times do
      get '/api/v1/auth/oauth_authorization', params: authorization_params, headers: auth_headers
      expect(response).to have_http_status(:ok)
    end
    expect(cache.read(TokenValidationService.cache_key_for(session_token.token))).to be_present
  end

  it 'rejects a valid service token' do
    allow(ENV).to receive(:[]).and_call_original
    allow(ENV).to receive(:[]).with('EVOAI_AUTH_API_TOKEN').and_return('service-token-test')
    get '/api/v1/auth/oauth_authorization', params: authorization_params,
        headers: { 'X-Service-Token' => 'service-token-test', 'Host' => 'localhost' }
    expect(response).to have_http_status(:forbidden)
    expect(JSON.parse(response.body).dig('error', 'code')).to eq('SESSION_REQUIRED')
  end

  it 'does not accept a refresh token as a bearer session' do
    session_token.update!(refresh_token: SecureRandom.hex(32))
    get '/api/v1/auth/oauth_authorization', params: authorization_params,
        headers: { 'Authorization' => "Bearer #{session_token.refresh_token}", 'Host' => 'localhost' }
    expect(response).to have_http_status(:unauthorized)
  end

  it 'requires explicit authorization even for trusted applications' do
    external_app.update!(trusted: true)
    expect do
      get '/api/v1/auth/oauth_authorization', params: authorization_params, headers: auth_headers
    end.not_to change(Doorkeeper::AccessGrant, :count)
    expect(response).to have_http_status(:ok)
    expect do
      post '/api/v1/auth/oauth_authorization', params: authorization_params, headers: auth_headers
    end.to change(Doorkeeper::AccessGrant, :count).by(1)
    expect(response).to have_http_status(:created)
  end

  it 'authorizes, exchanges the code, and keeps the session token active' do
    session_token
    post '/api/v1/auth/oauth_authorization', params: authorization_params, headers: auth_headers
    expect(response).to have_http_status(:created)
    redirect_to = JSON.parse(response.body).dig('data', 'redirect_to')
    uri = URI.parse(redirect_to)
    expect("#{uri.scheme}://#{uri.host}#{uri.path}").to eq(external_app.redirect_uri)
    query = Rack::Utils.parse_query(uri.query)
    expect(query['state']).to eq('a+b')
    code = query.fetch('code')

    post '/oauth/token', params: { grant_type: 'authorization_code', code: code, client_id: external_app.uid,
                                  client_secret: external_app.secret, redirect_uri: external_app.redirect_uri }
    expect(response).to have_http_status(:ok)
    access_token = JSON.parse(response.body).fetch('access_token')
    get '/api/v1/auth/me', headers: { 'Authorization' => "Bearer #{access_token}", 'Host' => 'localhost' }
    expect(response).to have_http_status(:ok)

    expect(session_token.reload).not_to be_revoked
    post '/oauth/token', params: { grant_type: 'authorization_code', code: code, client_id: external_app.uid,
                                  client_secret: external_app.secret, redirect_uri: external_app.redirect_uri }
    expect(response).to have_http_status(:bad_request)
    expect(JSON.parse(response.body)['error']).to eq('invalid_grant')
  end

  it 'rejects the external access token and refresh token immediately after logout' do
    cache = ActiveSupport::Cache::MemoryStore.new
    allow(Rails).to receive(:cache).and_return(cache)

    post '/api/v1/auth/oauth_authorization', params: authorization_params, headers: auth_headers
    expect(response).to have_http_status(:created)
    code = Rack::Utils.parse_query(URI.parse(JSON.parse(response.body).dig('data', 'redirect_to')).query).fetch('code')
    post '/oauth/token', params: { grant_type: 'authorization_code', code: code, client_id: external_app.uid,
                                  client_secret: external_app.secret, redirect_uri: external_app.redirect_uri }
    expect(response).to have_http_status(:ok)
    tokens = JSON.parse(response.body)
    access_token = tokens.fetch('access_token')
    refresh_token = tokens.fetch('refresh_token')
    external_headers = { 'Authorization' => "Bearer #{access_token}", 'Host' => 'localhost' }

    get '/api/v1/auth/me', headers: external_headers
    expect(response).to have_http_status(:ok)
    post '/api/v1/auth/logout', headers: auth_headers
    expect(response).to have_http_status(:ok)
    expect(cache.read(TokenValidationService.cache_key_for(access_token))).to be_nil

    get '/api/v1/auth/me', headers: external_headers
    expect(response).to have_http_status(:unauthorized)
    expect(cache.read(TokenValidationService.cache_key_for(access_token))).to be_nil
    post '/oauth/token', params: { grant_type: 'refresh_token', refresh_token: refresh_token,
                                  client_id: external_app.uid, client_secret: external_app.secret }
    expect(response).to have_http_status(:bad_request)
    expect(JSON.parse(response.body)['error']).to eq('invalid_grant')
  end

  it 'rejects an incorrect client secret' do
    post '/api/v1/auth/oauth_authorization', params: authorization_params, headers: auth_headers
    code = Rack::Utils.parse_query(URI.parse(JSON.parse(response.body).dig('data', 'redirect_to')).query).fetch('code')
    post '/oauth/token', params: { grant_type: 'authorization_code', code: code, client_id: external_app.uid,
                                  client_secret: 'wrong', redirect_uri: external_app.redirect_uri }
    expect(response).to have_http_status(:unauthorized).or have_http_status(:bad_request)
    expect(JSON.parse(response.body)['error']).to eq('invalid_client')
  end

  it 'publishes metadata for supported flows and the frontend authorization UI' do
    get '/.well-known/oauth-authorization-server'
    expect(response).to have_http_status(:ok)
    metadata = JSON.parse(response.body)
    expect(metadata['grant_types_supported']).to eq(%w[authorization_code refresh_token])
    expect(metadata).not_to have_key('registration_endpoint')
    expect(metadata).not_to have_key('code_challenge_methods_supported')
    expect(metadata.dig('evolution_extensions', 'authorization_ui')).to end_with('/oauth/authorize')
    expect(metadata.dig('evolution_extensions')).not_to have_key('validate_client_endpoint')
    expect(metadata.dig('evolution_extensions')).not_to have_key('available_accounts_endpoint')
    expect(metadata.dig('evolution_extensions')).not_to have_key('dynamic_oauth_available')
    expect(metadata.dig('evolution_extensions')).not_to have_key('dynamic_client_format')
  end
end
