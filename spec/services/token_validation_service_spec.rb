# frozen_string_literal: true

require 'rails_helper'

RSpec.describe TokenValidationService do
  let(:cache) { ActiveSupport::Cache::MemoryStore.new }
  let(:user) do
    User.create!(name: 'Token User', email: "token-#{SecureRandom.hex(5)}@example.com",
                 password: 'Valid1!Pass', password_confirmation: 'Valid1!Pass', confirmed_at: Time.current)
  end
  let(:application) do
    OauthApplication.create!(name: 'Token App', uid: "token-#{SecureRandom.hex(5)}",
                             secret: SecureRandom.hex(24), redirect_uri: 'https://client.example/callback',
                             scopes: 'read', confidential: true)
  end
  let(:token) do
    Doorkeeper::AccessToken.create!(application: application, resource_owner_id: user.id,
                                    expires_in: 3600, scopes: 'read')
  end
  let(:request) { double('request', headers: { 'Authorization' => "Bearer #{token.token}" }) }
  let(:cache_key) { described_class.cache_key_for(token.token) }

  before { allow(Rails).to receive(:cache).and_return(cache) }

  [false, true].each do |cached|
    context "with #{cached ? 'a cached' : 'no cached'} result" do
      before do
        cache.write(cache_key, { user: 'cached', token: 'cached' }) if cached
      end

      it 'rejects a revoked token immediately without writing to the cache' do
        token.revoke
        expect(cache).not_to receive(:write)
        expect { described_class.new(request).validate! }
          .to raise_error(described_class::InvalidToken, 'Token has been revoked')
        expect(cache.read(cache_key)).to be_nil unless cached
      end

      it 'rejects an expired token without writing to the cache' do
        token.update!(created_at: 2.hours.ago)
        expect(cache).not_to receive(:write)
        expect { described_class.new(request).validate! }
          .to raise_error(described_class::ExpiredToken, 'Token has expired')
      end
    end
  end

  it 'caches a valid token and returns the cached result on the next call' do
    result = described_class.new(request).validate!
    expect(result[:user]).to be_present
    expect(result[:token]).to be_present
    expect(cache.read(cache_key)).to eq(result)
    expect(described_class.new(request).validate!).to eq(result)
  end
end
