class OauthAuthorizationController < Doorkeeper::AuthorizationsController
  skip_before_action :authenticate_resource_owner!, raise: false

  def new
    frontend_url = ENV.fetch('FRONTEND_URL', 'http://localhost:5173')
    query = request.query_string
    redirect_to "#{frontend_url}/oauth/authorize#{"?#{query}" if query.present?}", allow_other_host: true
  end

  def create
    head :not_found
  end

  def destroy
    head :not_found
  end
end
