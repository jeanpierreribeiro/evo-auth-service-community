# frozen_string_literal: true

require 'rails_helper'

# Recurso `helpers` do Ajudantes (HC5): o catálogo precisa reconhecer
# `helpers.use` e `helpers.manage`, e o editor de papéis (api_format) precisa
# receber as duas ações como permissões editáveis (não básicas, sem implied_by).
RSpec.describe ResourceActionsConfig, 'recurso helpers' do
  describe '.valid_permission?' do
    it 'reconhece helpers.use e helpers.manage' do
      expect(described_class.valid_permission?('helpers.use')).to be(true)
      expect(described_class.valid_permission?('helpers.manage')).to be(true)
    end
  end

  describe '.api_format' do
    let(:format) { described_class.api_format }

    it 'expõe use e manage em helpers, não básicas e sem implied_by' do
      resource = format[:resources][:helpers]

      expect(resource).not_to be_nil
      expect(resource[:actions]).to include(:use, :manage)

      %i[use manage].each do |action|
        entry = resource[:actions][action]
        expect(entry[:basic]).to be(false)
        expect(entry[:implied_by]).to be_nil
      end
    end
  end
end
