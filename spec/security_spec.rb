# frozen_string_literal: true

# (c) 2026 Ribose Inc.

require 'spec_helper'

describe 'security profile' do
  let(:rnp) do
    rnp = Rnp.new
    rnp.load_keys(format: 'GPG',
                  input: Rnp::Input.from_path('spec/data/keyrings/gpg/secring.gpg'))
    rnp.password_provider = 'password'
    rnp
  end

  describe Rnp.instance_method(:security_rule),
           skip: !LibRnp::HAVE_RNP_GET_SECURITY_RULE do
    it 'returns the default rule for a hash algorithm' do
      # SHA1 data signatures are marked insecure since 2019-01-19 by
      # the default security profile
      rule = rnp.security_rule(type: 'hash algorithm', name: 'SHA1',
                               time: 1_700_000_000, usage: :data)
      expect(rule[:level]).to eql LibRnp::RNP_SECURITY_INSECURE
      expect(rule[:from]).to eql 1_547_856_000
    end

    it 'falls back to the default level when there is no matching rule' do
      rule = rnp.security_rule(type: 'hash algorithm', name: 'SHA256',
                               time: 1_700_000_000)
      expect(rule[:level]).to eql LibRnp::RNP_SECURITY_DEFAULT
      expect(rule[:from]).to eql 0
    end

    it 'raises an error on an unknown feature name' do
      expect do
        rnp.security_rule(type: 'hash algorithm', name: 'FAKE')
      end.to raise_error(Rnp::Error)
    end
  end

  describe 'security rule allow/deny roundtrip',
           skip: !LibRnp::HAVE_RNP_ADD_SECURITY_RULE do
    let(:sha1_signature) do
      begin
        rnp.add_security_rule(type: 'hash algorithm', name: 'SHA1',
                              level: :default, override: true,
                              usage: :sign_data)
      rescue Rnp::Error
        # librnp builds without action flags reject the rule; they allow
        # SHA1 signing by default
      end
      rnp.detached_sign(input: Rnp::Input.from_string('data'),
                        signers: [rnp.find_key(userid: 'key0-uid1')],
                        hash: 'SHA1',
                        armored: false)
    end

    def verify(signature)
      verify = rnp.start_detached_verify(
        data: Rnp::Input.from_string('data'),
        signature: Rnp::Input.from_string(signature)
      )
      verify.execute
    end

    it 'rejects SHA1 signatures, allows them with an override rule, and rejects again after removal' do
      # the default profile marks SHA1 data signatures as insecure
      expect { verify(sha1_signature) }
        .to raise_error(Rnp::InvalidSignatureError)

      # add an overriding rule, allowing SHA1
      rnp.add_security_rule(type: 'hash algorithm', name: 'SHA1',
                            level: :default, override: true)
      expect { verify(sha1_signature) }.to_not raise_error

      # remove the overriding rule, restoring the default behavior
      removed = rnp.remove_security_rule(type: 'hash algorithm',
                                         name: 'SHA1',
                                         level: :default,
                                         override: true)
      expect(removed).to be 1
      expect { verify(sha1_signature) }
        .to raise_error(Rnp::InvalidSignatureError)
    end

    it 'reports the added rule via security_rule' do
      from = Time.at(1_600_000_000)
      rnp.add_security_rule(type: 'hash algorithm', name: 'SHA512',
                            level: :insecure, from: from)
      rule = rnp.security_rule(type: 'hash algorithm', name: 'SHA512',
                               time: 1_700_000_000)
      expect(rule[:level]).to eql LibRnp::RNP_SECURITY_INSECURE
      expect(rule[:from]).to eql 1_600_000_000
    end

    it 'rejects an invalid level' do
      expect do
        rnp.add_security_rule(type: 'hash algorithm', name: 'SHA1',
                              level: :bogus)
      end.to raise_error(ArgumentError)
    end

    it 'rejects an invalid usage' do
      expect do
        rnp.add_security_rule(type: 'hash algorithm', name: 'SHA1',
                              level: :default, usage: :bogus)
      end.to raise_error(ArgumentError)
    end
  end

  describe Rnp.instance_method(:security_rule_count),
           skip: !LibRnp::HAVE_RNP_GET_SECURITY_RULE_COUNT do
    it 'counts the rules in the default security profile' do
      count = rnp.security_rule_count
      expect(count).to be > 0
      expect(rnp.security_rules.length).to eql count if LibRnp::HAVE_RNP_GET_SECURITY_RULE_AT
    end
  end

  describe Rnp.instance_method(:security_rule_at),
           skip: !LibRnp::HAVE_RNP_GET_SECURITY_RULE_AT do
    it 'enumerates every rule and normalizes the type string' do
      rules = rnp.security_rules
      # hash, symmetric and public-key rules carry the feature type string
      # accepted by add_security_rule; the other rule-table types keep
      # librnp's own name
      types = ['hash algorithm', 'symmetric algorithm', 'public key algorithm',
               'integrity', 'aead', 's2k', 'any']
      rules.each_with_index do |rule, index|
        expect(rnp.security_rule_at(index)).to eql rule
        expect(rule[:name]).to be_a(String)
        expect(types).to include(rule[:type])
      end
    end

    it 'finds the default insecure SHA1 hash rule' do
      rule = rnp.security_rules.find do |candidate|
        candidate[:type] == 'hash algorithm' && candidate[:name] == 'SHA1' &&
          candidate[:level] == LibRnp::RNP_SECURITY_INSECURE
      end
      expect(rule).not_to be_nil
    end

    it 'raises for an out-of-range index' do
      expect do
        rnp.security_rule_at(rnp.security_rule_count)
      end.to raise_error(Rnp::Error)
    end
  end

  describe Rnp.instance_method(:fips_mode_enabled?),
           skip: !LibRnp::HAVE_RNP_IS_FIPS_MODE_ENABLED do
    it 'reports whether librnp was built with FIPS defaults' do
      expect(rnp.fips_mode_enabled?).to be false
    end
  end

  describe 'security rule action flags' do
    it 'exposes the action flag constants' do
      expect(LibRnp::RNP_SECURITY_SIGN_KEY).to eql(1 << 3)
      expect(LibRnp::RNP_SECURITY_SIGN_DATA).to eql(1 << 4)
      expect(LibRnp::RNP_SECURITY_ENCRYPT).to eql(1 << 5)
      expect(LibRnp::RNP_SECURITY_DECRYPT).to eql(1 << 6)
      expect(LibRnp::RNP_SECURITY_GENERATE_KEY).to eql(1 << 7)
    end
  end

  describe Rnp.instance_method(:timestamp=),
           skip: !LibRnp::HAVE_RNP_SET_TIMESTAMP do
    it 'uses the timestamp as the creation time for generated keys' do
      stamp = 1_500_000_000
      rnp.timestamp = stamp
      op = rnp.start_generate(type: 'RSA')
      op.bits = 1024
      op.userid = 'timestamped'
      op.execute
      expect(op.key.creation_time.to_i).to eql stamp
      rnp.timestamp = 0
    end
  end
end
