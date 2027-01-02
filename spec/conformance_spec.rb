# frozen_string_literal: true

# (c) 2026 Ribose Inc.

require 'json'

require 'spec_helper'

# Shared helpers and runtime capability detection for the versioned
# cross-binding OpenPGP conformance corpus (rnpgp/rnp#2984).
module Conformance
  MANIFEST_PATH =
    File.expand_path('../conformance/v1/manifest.json', __dir__).freeze
  CORPUS_ROOT = File.dirname(MANIFEST_PATH).freeze
  OPERATIONS = %w[
    parse_certificate
    verify_detached
    sign_detached_roundtrip
    encrypt_decrypt_roundtrip
    decrypt
    verify_receipt
    policy_override
  ].freeze

  def self.manifest
    @manifest ||= JSON.parse(File.read(MANIFEST_PATH))
  end

  def self.cases
    manifest.fetch('cases')
  end

  def self.corpus_path(relative)
    File.join(CORPUS_ROOT, relative)
  end

  def self.path_input(relative)
    Rnp::Input.from_path(corpus_path(relative))
  end

  def self.load_keyring(path, public_keys: true, secret_keys: false)
    rnp = Rnp.new
    # Read key files into memory so librnp's keyring cache cannot write
    # sidecar .cache files into the vendored corpus directory.
    data = File.binread(corpus_path(path))
    rnp.load_keys(format: 'GPG', input: Rnp::Input.from_string(data),
                  public_keys: public_keys, secret_keys: secret_keys)
    rnp
  end

  def self.load_certificate(path)
    load_keyring(path, public_keys: true, secret_keys: false)
  end

  def self.load_secret_key(path)
    load_keyring(path, public_keys: true, secret_keys: true)
  end

  def self.keys_in(rnp)
    rnp.each_fingerprint.map { |fpr| rnp.find_key(fingerprint: fpr) }.compact
  end

  def self.primary_key(rnp)
    keys_in(rnp).find(&:primary?)
  end

  def self.signing_key(rnp)
    primary = primary_key(rnp)
    return nil unless primary
    return primary if primary.secret_key_present? && primary.can?('sign')

    primary.default_key(:sign)
  end

  def self.encryption_key(rnp)
    primary = primary_key(rnp)
    return nil unless primary

    primary.default_key(:encrypt) ||
      ([primary] + primary.subkeys).find { |key| key.can?('encrypt') }
  end

  def self.detached_verify(rnp, data_input, signature_input)
    op = rnp.start_detached_verify(data: data_input,
                                   signature: signature_input)
    op.execute
    op
  end

  def self.capabilities
    @capabilities ||= begin
      list = []
      list << 'crypto-refresh' if crypto_refresh?
      list << 'pqc' if pqc?
      list << 'aead' if aead?
      list << 'security-rules' if security_rules?
      list
    end
  end

  def self.pk_supported?(name)
    Rnp.supports?('public key algorithm', name)
  rescue Rnp::FeatureNotAvailableError
    false
  end

  def self.crypto_refresh?
    pk_supported?('ED448') && pk_supported?('X448')
  end

  def self.pqc?
    crypto_refresh? &&
      pk_supported?('ML-DSA-65+ED25519') &&
      pk_supported?('ML-KEM-768+X25519')
  end

  def self.aead?
    algorithms = Rnp.supported_features('aead algorithm')
    Array(algorithms).any? { |alg| alg != 'None' }
  rescue Rnp::FeatureNotAvailableError
    false
  end

  def self.security_rules?
    LibRnp.const_defined?(:HAVE_RNP_ADD_SECURITY_RULE) &&
      LibRnp::HAVE_RNP_ADD_SECURITY_RULE
  end

  def self.skip_reason(test_case)
    operation = test_case.fetch('operation')
    return "unsupported operation: #{operation}" unless OPERATIONS.include?(operation)

    missing = Array(test_case['capabilities']) - capabilities
    return "requires unsupported capabilities: #{missing.join(', ')}" if missing.any?

    nil
  end
end

# RSpec-side helpers that assert the manifest expectations. Included in
# the example group below so `expect` is available.
module ConformanceSpecHelpers
  def expect_conformance_case(test_case)
    public_send("expect_#{test_case.fetch('operation')}", test_case)
  end

  def expect_parse_certificate(test_case)
    if test_case['expect_error']
      expect_rnp_error do
        Conformance.load_certificate(test_case.fetch('certificate'))
      end
      return
    end

    rnp = Conformance.load_certificate(test_case.fetch('certificate'))
    primary = Conformance.primary_key(rnp)
    expect(primary).not_to be_nil

    expected = test_case.fetch('expect')
    expect_primary_key(primary, expected)
    expect_primary_userid_and_subkeys(primary, expected)
  end

  def expect_primary_key(primary, expected)
    expect(primary.fingerprint.upcase).to eql(expected.fetch('fingerprint').upcase)
    expect(primary.version).to eql(expected.fetch('version'))
    expect(primary.type).to eql(expected.fetch('algorithm'))
  end

  def expect_primary_userid_and_subkeys(primary, expected)
    expect(primary.primary_userid).to eql(expected.fetch('userid'))
    expect(primary.subkeys.map(&:type)).to eql(expected.fetch('subkey_algorithms'))
  end

  def expect_verify_detached(test_case)
    rnp = Conformance.load_certificate(test_case.fetch('certificate'))
    data_input = Conformance.path_input(test_case.fetch('data'))
    signature_input = Conformance.path_input(test_case.fetch('signature'))
    expected = test_case.fetch('expect')

    unless expected.fetch('valid')
      expect(signature_valid?(rnp, data_input, signature_input)).to be false
      return
    end

    op = Conformance.detached_verify(rnp, data_input, signature_input)
    expect_signature_result(op, expected)
  end

  def expect_sign_detached_roundtrip(test_case)
    signer_rnp = Conformance.load_secret_key(test_case.fetch('secret_key'))
    signer = Conformance.signing_key(signer_rnp)
    expect(signer).not_to be_nil

    data_input = Conformance.path_input(test_case.fetch('data'))
    signature = signer_rnp.detached_sign(input: data_input, signers: [signer],
                                         armored: false)
    verifier = Conformance.load_certificate(test_case.fetch('certificate'))
    op = Conformance.detached_verify(
      verifier,
      Conformance.path_input(test_case.fetch('data')),
      Rnp::Input.from_string(signature)
    )
    expect_signature_result(op, test_case.fetch('expect'))
  end

  def expect_encrypt_decrypt_roundtrip(test_case)
    encryptor = Conformance.load_certificate(test_case.fetch('certificate'))
    recipient = Conformance.encryption_key(encryptor)
    expect(recipient).not_to be_nil

    data = File.binread(Conformance.corpus_path(test_case.fetch('data')))
    ciphertext = encryptor.encrypt(input: Rnp::Input.from_string(data),
                                   recipients: [recipient], armored: false)
    decryptor = Conformance.load_secret_key(test_case.fetch('secret_key'))
    plaintext = decryptor.decrypt(input: Rnp::Input.from_string(ciphertext))
    expected_path = test_case.fetch('expect').fetch('plaintext')
    expected = File.binread(Conformance.corpus_path(expected_path))
    expect(plaintext.b).to eql(expected.b)
  end

  def expect_decrypt(test_case)
    rnp = Conformance.load_secret_key(test_case.fetch('secret_key'))
    ciphertext_input = Conformance.path_input(test_case.fetch('ciphertext'))
    if test_case['expect_error']
      expect_rnp_error { rnp.decrypt(input: ciphertext_input) }
      return
    end

    plaintext = rnp.decrypt(input: ciphertext_input)
    expected_path = test_case.fetch('expect').fetch('plaintext')
    expected = File.binread(Conformance.corpus_path(expected_path))
    expect(plaintext.b).to eql(expected.b)
  end

  def expect_verify_receipt(test_case)
    receipt = File.binread(Conformance.corpus_path(test_case.fetch('receipt')))
    rnp = Conformance.load_certificate(test_case.fetch('certificate'))
    op = Conformance.detached_verify(
      rnp,
      Rnp::Input.from_string(receipt),
      Conformance.path_input(test_case.fetch('signature'))
    )
    expected = test_case.fetch('expect')
    expect_signature_result(op, expected)
    expected.fetch('contains').each do |text|
      expect(receipt.b).to include(text.b)
    end
  end

  def expect_policy_override(test_case)
    rnp = Rnp.new
    apply_security_rule(rnp, test_case.fetch('rule'))
    cert_data = File.binread(
      Conformance.corpus_path(test_case.fetch('certificate'))
    )
    rnp.load_keys(
      format: 'GPG',
      input: Rnp::Input.from_string(cert_data),
      public_keys: true,
      secret_keys: false
    )
    op = Conformance.detached_verify(
      rnp,
      Conformance.path_input(test_case.fetch('data')),
      Conformance.path_input(test_case.fetch('signature'))
    )
    expect_signature_result(op, test_case.fetch('expect'))
  end

  def apply_security_rule(rnp, rule)
    options = {
      type: rule.fetch('type'),
      name: rule.fetch('name'),
      level: rule.fetch('level').to_sym,
      override: rule.fetch('override', false)
    }
    options[:from] = rule['from'] if rule.key?('from')
    options[:usage] = rule['usage'].to_sym if rule.key?('usage')
    rnp.add_security_rule(**options)
  end

  def expect_signature_result(verification, expected)
    signatures = verification.signatures
    expect(signatures.any?).to be true
    expect(signatures.all?(&:good?)).to be true
    expected_fpr = expected.fetch('signer_fingerprint').upcase
    expect(signer_fingerprints(signatures)).to include(expected_fpr)
  end

  def signature_valid?(rnp, data_input, signature_input)
    op = Conformance.detached_verify(rnp, data_input, signature_input)
    op.signatures.any? && op.signatures.all?(&:good?)
  rescue Rnp::FeatureNotAvailableError
    raise
  rescue Rnp::Error
    false
  end

  def signer_fingerprints(signatures)
    signatures.map { |signature| signature.key&.fingerprint&.upcase }.compact
  end

  def expect_rnp_error
    error = nil
    begin
      yield
    rescue Rnp::FeatureNotAvailableError
      raise
    rescue Rnp::Error => e
      error = e
    end
    expect(error).not_to be_nil
  end
end

describe Conformance do
  include ConformanceSpecHelpers

  it 'declares conformance corpus version 1' do
    expect(described_class.manifest['version']).to be 1
  end

  described_class.cases.each do |test_case|
    it test_case.fetch('id') do
      reason = described_class.skip_reason(test_case)
      skip reason if reason

      begin
        expect_conformance_case(test_case)
      rescue Rnp::FeatureNotAvailableError => e
        skip "runtime does not provide a required API: #{e.message}"
      end
    end
  end
end
