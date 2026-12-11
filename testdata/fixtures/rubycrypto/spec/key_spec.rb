require 'openssl'

RSpec.describe 'keys' do
  it 'generates' do
    OpenSSL::PKey::RSA.generate(2048) # mirasec:expect RSA scope=test
    OpenSSL::PKey::EC.generate('prime256v1') # mirasec:expect PRIME256V1 scope=test
    expect('RS256').to be_a(String) # mirasec:expect RS256 scope=test
  end
end
