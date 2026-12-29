# frozen_string_literal: true

class Api::V1::OauthAuthorizationsController < Api::V1::BaseController
  before_action :require_session_token!

  def show
    pre_authorization, reason = authorization_request
    return render_invalid_authorization(reason) if reason

    success_response(data: {
      application_name: pre_authorization.client.name,
      redirect_uri: pre_authorization.redirect_uri,
      scopes: pre_authorization.scopes.to_a.map(&:to_s)
    })
  end

  def create
    pre_authorization, reason = authorization_request
    return render_invalid_authorization(reason) if reason

    response = Doorkeeper::OAuth::CodeRequest.new(pre_authorization, current_user).authorize
    success_response(data: { redirect_to: response.redirect_uri }, status: :created)
  end

  private

  def require_session_token!
    token = @token_validator&.token
    valid_session = @token_validator&.token_type == :bearer &&
      token&.application&.uid == AuthHelper::OAUTH_CONFIG[:uid]
    return if valid_session

    error_response('SESSION_REQUIRED', 'A session token is required', status: :forbidden)
  end

  def authorization_request
    fields = Doorkeeper.config.custom_access_token_attributes.map(&:to_sym) + %i[
      client_id code_challenge code_challenge_method response_type response_mode
      redirect_uri scope state
    ]
    return [nil, 'invalid_parameter'] if fields.any? { |field| params.key?(field) && !params[field].is_a?(String) }
    return [nil, 'pkce_not_supported'] if params.key?(:code_challenge) || params.key?(:code_challenge_method)
    return [nil, 'unsupported_response_mode'] if params.key?(:response_mode) && params[:response_mode] != 'query'

    redirect_uri = params[:redirect_uri]
    if redirect_uri
      begin
        scheme = URI.parse(redirect_uri).scheme&.downcase
        return [nil, 'out_of_band_redirect_uri'] if scheme == 'urn'
        return [nil, 'unsafe_redirect_uri_scheme'] if %w[javascript data vbscript file blob].include?(scheme)
      rescue URI::InvalidURIError
        return [nil, 'invalid_redirect_uri']
      end
    end

    permitted = params.slice(*fields).permit(*fields)
    pre_authorization = Doorkeeper::OAuth::PreAuthorization.new(Doorkeeper.configuration, permitted, current_user)
    unless pre_authorization.authorizable?
      return [nil, pre_authorization.invalid_request_reason || pre_authorization.error&.to_s&.underscore || 'invalid_request']
    end

    application = pre_authorization.client.application
    return [nil, 'client_not_confidential'] unless application.confidential?
    return [nil, 'internal_client'] if application.uid == AuthHelper::OAUTH_CONFIG[:uid]
    return [nil, 'redirect_uri_mismatch'] unless application.redirect_uri.split.include?(redirect_uri)

    [pre_authorization, nil]
  end

  def render_invalid_authorization(reason)
    error_response(
      'INVALID_AUTHORIZATION_REQUEST',
      'The authorization request is invalid',
      details: { reason: reason },
      status: :unprocessable_entity
    )
  end
end
