require 'spec_helper'

RSpec.describe OmniAuth::Strategies::OAuth2MultipleState do
  let(:request) { double('Request', params: {}, cookies: {}, env: {}) }
  let(:app) { -> { [200, {}, ['Hello.']] } }

  subject do
    OmniAuth::Strategies::OAuth2MultipleState.new(app, 'client_id', 'client_secret', {
                                                    client_options: {
                                                      site: 'https://example.com',
                                                      authorize_url: '/oauth/authorize',
                                                      token_url: '/oauth/token'
                                                    }
                                                  }).tap do |strategy|
      allow(strategy).to receive(:request) { request }
    end
  end

  describe '#client' do
    it 'has the correct client options' do
      expect(subject.client.site).to eq('https://example.com')
      expect(subject.client.options[:authorize_url]).to eq('/oauth/authorize')
      expect(subject.client.options[:token_url]).to eq('/oauth/token')
    end
  end

  describe '#authorize_params' do
    before do
      states = (1..5).map { |i| "state#{i}" }
      origins = (1..5).map { |i| ["state#{i}", 'origin'] }.to_h
      verifiers = (1..5).map { |i| ["state#{i}", "verifier#{i}"] }.to_h

      allow(subject).to receive(:session).and_return({
                                                       'omniauth.origin' => 'origin',
                                                       'omniauth.states' => states,
                                                       'omniauth.state_origins' => origins,
                                                       'pkce.code_verifiers' => verifiers
                                                     })

      allow(subject).to receive(:env).and_return({})
      subject.options.authorize_params = {}
    end

    it 'includes the state parameter' do
      allow(SecureRandom).to receive(:hex).and_return('state123')
      expect(subject.authorize_params[:state]).to eq('state123')
    end

    it 'trims omniauth.states to the last 5 entries' do
      allow(SecureRandom).to receive(:hex).and_return('state6')
      subject.authorize_params

      expect(subject.session['omniauth.states'].length).to eq(5)
      expect(subject.session['omniauth.states']).to eq(%w[state2 state3 state4 state5 state6])
    end

    it 'trims omniauth.state_origins to the last 5 entries' do
      allow(SecureRandom).to receive(:hex).and_return('state6')
      subject.authorize_params

      expect(subject.session['omniauth.state_origins'].length).to eq(5)
      expect(subject.session['omniauth.state_origins']).to eq({
                                                                'state2' => 'origin',
                                                                'state3' => 'origin',
                                                                'state4' => 'origin',
                                                                'state5' => 'origin',
                                                                'state6' => 'origin'
                                                              })
    end

    it 'stores the pkce code_verifier keyed by state, not a single shared key' do
      allow(SecureRandom).to receive(:hex).and_return('state6')
      subject.authorize_params

      expect(subject.session['pkce.code_verifiers']['state6']).to be_a(String)
      # the previously-stored verifiers for other in-flight states must survive
      expect(subject.session['pkce.code_verifiers']['state5']).to eq('verifier5')
    end

    it 'does not clobber an in-flight verifier when a second authorize request starts before the first callback returns' do
      allow(SecureRandom).to receive(:hex).and_return('state_a')
      subject.authorize_params
      first_verifier = subject.session['pkce.code_verifiers']['state_a']

      allow(SecureRandom).to receive(:hex).and_return('state_b')
      subject.authorize_params

      expect(subject.session['pkce.code_verifiers']['state_a']).to eq(first_verifier)
      expect(subject.session['pkce.code_verifiers']['state_b']).not_to eq(first_verifier)
    end

    it 'trims pkce.code_verifiers to the last 5 entries' do
      allow(SecureRandom).to receive(:hex).and_return('state6')
      subject.authorize_params

      expect(subject.session['pkce.code_verifiers'].length).to eq(5)
      expect(subject.session['pkce.code_verifiers'].keys).to eq(%w[state2 state3 state4 state5 state6])
    end
  end

  describe '#request_phase' do
    before do
      allow(subject).to receive(:session).and_return({
                                                       'omniauth.origin' => '',
                                                       'omniauth.states' => [],
                                                       'omniauth.state_origins' => {}
                                                     })
    end

    it 'redirects to the authorize URL' do
      allow(SecureRandom).to receive(:hex).and_return('state6')
      allow(subject).to receive(:callback_url).and_return('https://example.com/callback')
      expect(subject).to receive(:redirect) do |url|
        uri = URI(url)
        expect(uri.to_s).to start_with('https://example.com/oauth/authorize?')
        expect(URI.decode_www_form(uri.query).to_h).to match(
          'client_id' => 'client_id',
          'redirect_uri' => 'https://example.com/callback',
          'response_type' => 'code',
          'state' => 'state6',
          'code_challenge' => /\A[\w-]{43}\z/,
          'code_challenge_method' => 'S256'
        )
      end
      subject.request_phase
    end
  end

  describe '#callback_phase' do
    let(:request) { instance_double('ActionDispatch::Request', params: { 'state' => 'state123', 'code' => 'auth_code' }) }
    let(:env) { {} }

    before do
      allow(subject).to receive(:request).and_return(request)
      allow(subject).to receive(:session).and_return({
        'omniauth.states' => ['state123'],
        'omniauth.state_origins' => { 'state123' => 'origin' }
      })
      allow(subject).to receive(:env).and_return(env)
    end

    context 'when state does not match' do
      it 'calls fail! with :csrf_detected' do
        allow(subject).to receive(:session).and_return({
          'omniauth.states' => ['invalid_state'],
          'omniauth.state_origins' => { 'invalid_state' => 'origin' }
        })
    
        expect(subject).to receive(:fail!).with(
          :csrf_detected,
          an_instance_of(described_class::CallbackError).and(having_attributes(error: :csrf_detected))
        )
    
        subject.callback_phase
      end
    end
  end
end
