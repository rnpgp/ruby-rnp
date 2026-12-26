# frozen_string_literal: true

require 'stringio'

require 'spec_helper'

# rubocop:disable-next RSpec/DescribeClass
RSpec.describe 'Ractor compatibility' do
  before do
    skip 'Ractor is not available on this Ruby' unless defined?(Ractor)
    skip 'Ractor is not supported on Windows' if FFI::Platform::IS_WINDOWS
  end

  def ractor_value(ractor)
    if Ractor.method_defined?(:value)
      ractor.value
    else
      ractor.take
    end
  end

  it 'reads constants and library metadata inside a Ractor' do
    result = ractor_value(Ractor.new do
      [Rnp::VERSION, Rnp.version_string, Rnp.default_homedir,
       Rnp.has?('input-reader-cb-no-ssize_t'), LibRnp::LIBRNP_PATH]
    end)

    expect(result).to eql([Rnp::VERSION, Rnp.version_string,
                           Rnp.default_homedir,
                           Rnp.has?('input-reader-cb-no-ssize_t'),
                           LibRnp::LIBRNP_PATH])
  end

  it 'maps librnp errors to Rnp::Error inside a Ractor' do
    error_class = ractor_value(Ractor.new do
      Rnp.new.find_key(keyid: 'deadbeef')
    rescue StandardError => e
      e.class
    end)

    expect(error_class).to eql Rnp::Error
  end

  it 'builds an armored output inside a Ractor' do
    text = ractor_value(Ractor.new do
      base = Rnp::Output.to_string
      armored = Rnp::Output.to_armor(base, 'message')
      armored.write('hello from a Ractor')
      armored.finish
      base.string
    end)

    expect(text).to start_with("-----BEGIN PGP MESSAGE-----\r\n")
  end

  it 'runs encrypt/decrypt in parallel Ractors' do
    # FFI callbacks are not safe to drive concurrently from several Ractors,
    # so parallel work sticks to memory inputs/outputs and unprotected keys
    # (no password callback); the callback path is covered by the single
    # Ractor example below.
    ractors = 2.times.map do |index|
      Ractor.new(index) do |idx; ctx, userid, out, enc, dec|
        ctx = Rnp.new
        userid = "ractor-#{idx}@rnp"
        ctx.generate_eddsa_25519(userid: userid, password: nil)
        out = Rnp::Output.to_string
        enc = ctx.start_encrypt(
          input: Rnp::Input.from_string("ractor-#{idx}"), output: out
        )
        enc.options = { armored: true, cipher: 'AES256', hash: 'SHA256' }
        enc.add_recipient(ctx.find_key(userid: userid))
        enc.execute
        encrypted = out.string
        out.close
        dec = Rnp::Output.to_string
        ctx.decrypt(input: Rnp::Input.from_string(encrypted), output: dec)
        [idx, dec.string]
      end
    end

    expect(ractors.map { |ractor| ractor_value(ractor) })
      .to eql([[0, 'ractor-0'], [1, 'ractor-1']])
  end

  it 'runs encrypt/decrypt with IO callbacks inside a Ractor' do
    pub = 'spec/data/keyrings/gpg/pubring.gpg'
    sec = 'spec/data/keyrings/gpg/secring.gpg'
    result = ractor_value(Ractor.new(pub, sec) do |pub_path, sec_path; ctx, out, enc, io|
      ctx = Rnp.new
      if LibRnp::HAVE_RNP_GET_SECURITY_RULE_COUNT
        %w[RSA ELGAMAL].each do |algo|
          ctx.add_security_rule(type: 'public key algorithm', name: algo,
                                level: :default, override: true)
        end
      end
      ctx.load_keys(format: 'GPG', input: Rnp::Input.from_path(pub_path))
      ctx.load_keys(format: 'GPG', input: Rnp::Input.from_path(sec_path))
      ctx.password_provider = ->(key, _reason) { key ? 'password' : 'pass1' }
      out = Rnp::Output.to_string
      enc = ctx.start_encrypt(
        input: Rnp::Input.from_io(StringIO.new('ractor-io')), output: out
      )
      enc.options = { armored: true, cipher: 'AES256', hash: 'SHA256' }
      enc.add_password('pass1')
      enc.add_signer(ctx.find_key(userid: 'key0-uid0'))
      enc.execute
      encrypted = out.string
      out.close
      io = StringIO.new
      out_io = Rnp::Output.to_io(io)
      ctx.decrypt(input: Rnp::Input.from_io(StringIO.new(encrypted)),
                  output: out_io)
      out_io.close
      io.string
    end)

    expect(result).to eql('ractor-io')
  end

  it 'invokes the key provider callback inside a Ractor' do
    pub = 'spec/data/keyrings/gpg/pubring.gpg'
    sec = 'spec/data/keyrings/gpg/secring.gpg'
    reqs = ractor_value(Ractor.new(pub, sec) do |pub_path, sec_path; ctx, seen, enc|
      ctx = Rnp.new
      ctx.load_keys(format: 'GPG', input: Rnp::Input.from_path(pub_path))
      seen = []
      ctx.key_provider = lambda do |idtype, id, secret|
        seen << [idtype, id, secret]
        ctx.load_keys(format: 'GPG', input: Rnp::Input.from_path(sec_path))
      end
      enc = ctx.start_encrypt(input: Rnp::Input.from_string('x'),
                              output: Rnp::Output.to_string)
      enc.add_signer(ctx.find_key(userid: 'key0-uid0'))
      seen
    end)

    expect(reqs.size).to be 1
    expect(reqs.first[0]).to eql 'fingerprint'
    expect(reqs.first[2]).to be true
  end

  it 'invokes the password provider callback inside a Ractor',
     skip: !LibRnp::HAVE_RNP_REQUEST_PASSWORD do
    sec = 'spec/data/keyrings/gpg/secring.gpg'
    result = ractor_value(Ractor.new(sec) do |sec_path; ctx, received|
      ctx = Rnp.new
      ctx.load_keys(format: 'GPG', input: Rnp::Input.from_path(sec_path))
      received = nil
      ctx.password_provider = lambda do |key, reason|
        received = [key&.keyid, reason]
        'the-password'
      end
      key = ctx.find_key(userid: 'key0-uid1')
      password = ctx.request_password('test context', key: key)
      [password, received]
    end)

    expect(result[0]).to eql 'the-password'
    expect(result[1][1]).to eql 'test context'
  end
end
