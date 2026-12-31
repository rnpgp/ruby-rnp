# frozen_string_literal: true

require 'spec_helper'

# Public key algorithm code points of librnp 0.19.0 (PGP_PKA_* in repgp_def.h).
# RFC 9980 assigns the values 30 to 36 only; the values 37 to 44 belong to the
# Internet-Draft draft-ietf-openpgp-nist-bp-comp, which is not part of RFC 9980.
# librnp 0.18.1 used other names and the provisional code points 105 to 119.
PQC_CODE_POINTS = {
  'ED25519' => 27,
  'ML-DSA-65+ED25519' => 30,
  'ML-DSA-87+ED448' => 31,
  'SLH-DSA-SHAKE-128s' => 32,
  'SLH-DSA-SHAKE-128f' => 33,
  'SLH-DSA-SHAKE-256s' => 34,
  'ML-KEM-768+X25519' => 35,
  'ML-KEM-1024+X448' => 36,
  'ML-KEM-768+ECDH-P384' => 37,
  'ML-KEM-1024+ECDH-P521' => 38,
  'ML-KEM-768+ECDH-BP384' => 39,
  'ML-KEM-1024+ECDH-BP512' => 40,
  'ML-DSA-65+ECDSA-P384' => 41,
  'ML-DSA-87+ECDSA-P521' => 42,
  'ML-DSA-65+ECDSA-BP384' => 43,
  'ML-DSA-87+ECDSA-BP512' => 44
}.freeze

PQC_COMPOSITE_ALGORITHMS = PQC_CODE_POINTS.reject { |_alg, code| code < 30 }.keys

# (signing primary key algorithm, encryption subkey algorithm) pairs, as in
# test_ffi_pqc_gen_enc_sign of librnp.
PQC_COMPOSITE_KEYS = [
  %w[ML-DSA-65+ED25519 ML-KEM-768+X25519],
  %w[ML-DSA-87+ED448 ML-KEM-1024+X448],
  %w[ML-DSA-65+ECDSA-P384 ML-KEM-768+ECDH-P384],
  %w[ML-DSA-87+ECDSA-P521 ML-KEM-1024+ECDH-P521],
  %w[ML-DSA-65+ECDSA-BP384 ML-KEM-768+ECDH-BP384],
  %w[ML-DSA-87+ECDSA-BP512 ML-KEM-1024+ECDH-BP512],
  %w[SLH-DSA-SHAKE-128f ML-KEM-768+X25519],
  %w[SLH-DSA-SHAKE-128s ML-KEM-768+X25519],
  %w[SLH-DSA-SHAKE-256s ML-KEM-1024+X448]
].freeze

# Public key algorithm names of librnp 0.18.1 that librnp 0.19.0 does not have.
PQC_REMOVED_ALGORITHMS = %w[
  ML-KEM-768+ECDH-P256 ML-KEM-1024+ECDH-P384 ML-KEM-768+ECDH-BP256
  ML-KEM-1024+ECDH-BP384 ML-DSA-65+ECDSA-P256 ML-DSA-87+ECDSA-P384
  ML-DSA-65+ECDSA-BP256 ML-DSA-87+ECDSA-BP384 SLH-DSA-SHA2 SLH-DSA-SHAKE
].freeze

PQC_DATA = 'spec/data/keys/pqc'
PQC_PLAINTEXT = 'post-quantum test data'
PQC_PKESK = 'Public-Key Encrypted Session Key'
PQC_SKESK = 'Symmetric-Key Encrypted Session Key'

pqc_supported = lambda do |alg|
  Rnp.supports?('public key algorithm', alg)
end

# The composite algorithms other than ML-KEM-768+X25519 exist in librnp 0.19.0
# only, and only in a build with both post-quantum cryptography and the
# crypto refresh enabled.
pqc_extended = pqc_supported.call('ML-KEM-768+ECDH-P384') &&
               pqc_supported.call('SLH-DSA-SHAKE-128f')
pqc_v6 = LibRnp::HAVE_RNP_OP_GENERATE_SET_V6_KEY
pqc_mldsa65_kem768 = pqc_supported.call('ML-DSA-65+ED25519') &&
                     pqc_supported.call('ML-KEM-768+X25519')

# rubocop:disable-next RSpec/DescribeClass -- exercises several Rnp classes
describe 'post-quantum cryptography and version 6 keys of librnp 0.19.0' do
  def generate_v4_key(rnp, primary, subkey)
    rnp.generate(type: primary, userid: 'pqc-test', bits: 0, password: nil,
                 subtype: subkey)
  end

  def generate_v6_key(rnp, primary, subkey)
    op = rnp.start_generate(type: primary)
    op.options = { userid: 'pqc-v6-test', v6: true }
    key = op.execute

    op = rnp.start_generate_subkey(primary: key, type: subkey)
    op.v6 = true
    op.execute
    rnp.find_key(fingerprint: key.fingerprint)
  end

  def public_key_packets(key)
    Rnp.parse(input: Rnp::Input.from_string(key.export_public(armored: false,
                                                              with_subkeys: true)))
  end

  def packet_of(pkts, tag)
    pkts.detect { |pkt| pkt['header']['tag.str'] == tag }
  end

  def plaintext_input
    Rnp::Input.from_string(PQC_PLAINTEXT)
  end

  def verify_message(rnp, message, algorithm)
    output = Rnp::Output.to_string
    verify = rnp.start_verify(input: Rnp::Input.from_string(message), output: output)
    verify.execute
    signatures = verify.signatures
    expect(signatures.map(&:good?)).to all(be true)
    expect(signatures.map { |sig| sig.handle.type }).to eql [algorithm]
    expect(output.string).to eql PQC_PLAINTEXT
  end

  def expect_key_properties(key, primary, subkey)
    expect(key.primary?).to be true
    expect(key.type).to eql primary
    expect(key.can?(:sign)).to be true
    expect(key.userids).not_to be_empty
    expect(key.subkeys.map(&:type)).to eql [subkey]
    expect(key.subkeys.first.can?(:encrypt)).to be true
  end

  def expect_key_packets(key, primary, subkey, version)
    pkts = public_key_packets(key)
    key_fields = packet_of(pkts, 'Public Key').slice('version', 'algorithm')
    subkey_fields = packet_of(pkts, 'Public Subkey').slice('version', 'algorithm')
    expect(key_fields).to eql('version' => version,
                              'algorithm' => PQC_CODE_POINTS.fetch(primary))
    expect(subkey_fields).to eql('version' => version,
                                 'algorithm' => PQC_CODE_POINTS.fetch(subkey))

    # the self-signatures are made with the primary key algorithm
    signatures = pkts.select { |pkt| pkt['header']['tag.str'] == 'Signature' }
    expect(signatures).not_to be_empty
    signatures.each do |pkt|
      expect(pkt.slice('version', 'algorithm')).to eql(
        'version' => version, 'algorithm' => PQC_CODE_POINTS.fetch(primary)
      )
    end
  end

  def expect_key_structure(key, primary, subkey, version)
    expect_key_properties(key, primary, subkey)
    expect_key_packets(key, primary, subkey, version)
  end

  def expect_sign_verify(rnp, key, primary)
    signature = rnp.detached_sign(input: plaintext_input, signers: key)
    sig_packet = Rnp.parse(input: Rnp::Input.from_string(signature)).first
    expect(sig_packet['algorithm']).to eql PQC_CODE_POINTS.fetch(primary)
    rnp.detached_verify(data: plaintext_input, signature: Rnp::Input.from_string(signature))

    verify_message(rnp, rnp.sign(input: plaintext_input, signers: key), primary)
  end

  def expect_encrypt_decrypt(rnp, key, subkey_code, pkesk_version: 3)
    encrypted = rnp.encrypt(input: plaintext_input, recipients: key)
    pkesk = packet_of(Rnp.parse(input: Rnp::Input.from_string(encrypted)), PQC_PKESK)
    expect(pkesk['version']).to eql pkesk_version
    expect(pkesk['algorithm']).to eql subkey_code
    expect(rnp.decrypt(input: Rnp::Input.from_string(encrypted))).to eql PQC_PLAINTEXT
  end

  def expect_encrypt_and_sign(rnp, key, primary)
    encrypted = rnp.encrypt_and_sign(input: plaintext_input, recipients: key,
                                     signers: key)
    expect(rnp.decrypt(input: Rnp::Input.from_string(encrypted))).to eql PQC_PLAINTEXT
    verify_message(rnp, encrypted, primary)
  end

  describe 'algorithm names', skip: !pqc_extended do
    it 'reports the composite algorithms of librnp 0.19.0' do
      features = Rnp.supported_features('public key algorithm')
      PQC_COMPOSITE_ALGORITHMS.each do |alg|
        expect(features).to include alg
        expect(Rnp.supports?('public key algorithm', alg)).to be true
      end
    end

    it 'does not report the algorithm names of librnp 0.18.1' do
      features = Rnp.supported_features('public key algorithm')
      PQC_REMOVED_ALGORITHMS.each do |alg|
        expect(features).not_to include alg
        expect(Rnp.supports?('public key algorithm', alg)).to be false
      end
    end

    it 'rejects the algorithm names of librnp 0.18.1 in key generation' do
      rnp = Rnp.new
      PQC_REMOVED_ALGORITHMS.each do |alg|
        expect { rnp.start_generate(type: alg) }.to raise_error(Rnp::Error)
        expect do
          rnp.generate(type: alg, userid: 'removed', bits: 0, password: nil)
        end.to raise_error(Rnp::Error)
      end
    end
  end

  describe 'a version 4 key',
           skip: !(pqc_extended && pqc_mldsa65_kem768) do
    it 'uses ML-KEM-768+X25519 as its only post-quantum composite' do
      rnp = Rnp.new
      key = generate_v4_key(rnp, 'ED25519', 'ML-KEM-768+X25519')
      expect_key_structure(key, 'ED25519', 'ML-KEM-768+X25519', 4)
      expect_sign_verify(rnp, key, 'ED25519')
      expect_encrypt_decrypt(rnp, key, PQC_CODE_POINTS.fetch('ML-KEM-768+X25519'))
      expect_encrypt_and_sign(rnp, key, 'ED25519')

      # the key survives a binary export and import
      public = key.export_public(armored: false, with_subkeys: true)
      secret = key.export_secret(armored: false, with_subkeys: true)
      other = Rnp.new
      other.import_keys(input: Rnp::Input.from_string(public))
      other.import_keys(input: Rnp::Input.from_string(secret))
      imported = other.find_key(fingerprint: key.fingerprint)
      expect(imported.type).to eql 'ED25519'
      expect(imported.subkeys.map(&:type)).to eql ['ML-KEM-768+X25519']
      expect_sign_verify(other, imported, 'ED25519')
    end
  end

  PQC_COMPOSITE_KEYS.each do |primary, subkey|
    describe "a version 6 key with #{primary} and #{subkey}",
             skip: !(pqc_extended && pqc_v6 &&
                     pqc_supported.call(primary) && pqc_supported.call(subkey)) do
      let(:rnp) { Rnp.new }
      let(:key) { generate_v6_key(rnp, primary, subkey) }

      it 'generates, signs and encrypts' do
        expect_key_structure(key, primary, subkey, 6)
        expect_sign_verify(rnp, key, primary)
        # without the switch the PQC_PKESK version stays at 3
        expect_encrypt_decrypt(rnp, key, PQC_CODE_POINTS.fetch(subkey), pkesk_version: 3)
        expect_encrypt_and_sign(rnp, key, primary)
      end

      it 'encrypts with version 6 PKESK packets' do
        output = Rnp::Output.to_string
        enc = rnp.start_encrypt(input: plaintext_input, output: output)
        enc.pkesk_v6 = true
        enc.add_recipient(key)
        enc.execute

        encrypted = output.string
        pkesk = packet_of(Rnp.parse(input: Rnp::Input.from_string(encrypted)), PQC_PKESK)
        expect(pkesk['version']).to be 6
        expect(pkesk['algorithm']).to eql PQC_CODE_POINTS.fetch(subkey)
        expect(rnp.decrypt(input: Rnp::Input.from_string(encrypted))).to eql PQC_PLAINTEXT
      end
    end
  end

  describe 'export and import of version 6 keys',
           skip: !(pqc_extended && pqc_v6 && pqc_mldsa65_kem768) do
    let(:rnp) { Rnp.new }
    let(:key) { generate_v6_key(rnp, 'ML-DSA-65+ED25519', 'ML-KEM-768+X25519') }

    it 'exports and imports binary keys' do
      expect_key_structure(key, 'ML-DSA-65+ED25519', 'ML-KEM-768+X25519', 6)
      fingerprint = key.fingerprint
      subkey_fingerprint = key.subkeys.first.fingerprint

      public = key.export_public(armored: false, with_subkeys: true)
      secret = key.export_secret(armored: false, with_subkeys: true)

      other = Rnp.new
      result = other.import_keys(input: Rnp::Input.from_string(public))
      expect(result['keys'].map { |k| k['public'] }).to eql %w[new new]
      imported = other.find_key(fingerprint: fingerprint)
      expect(imported.type).to eql 'ML-DSA-65+ED25519'
      expect(imported.public_key_present?).to be true
      expect(imported.secret_key_present?).to be false
      expect(imported.subkeys.map(&:fingerprint)).to eql [subkey_fingerprint]

      result = other.import_keys(input: Rnp::Input.from_string(secret))
      expect(result['keys'].map { |k| k['secret'] }).to eql %w[new new]
      imported = other.find_key(fingerprint: fingerprint)
      expect(imported.secret_key_present?).to be true
      expect_key_structure(imported, 'ML-DSA-65+ED25519', 'ML-KEM-768+X25519', 6)

      # the imported secret key signs and decrypts
      message = other.sign(input: plaintext_input, signers: imported)
      verify_message(other, message, 'ML-DSA-65+ED25519')
      encrypted = other.encrypt(input: plaintext_input, recipients: imported)
      expect(other.decrypt(input: Rnp::Input.from_string(encrypted))).to eql PQC_PLAINTEXT

      # and the original keyring verifies what the imported key made
      verify_message(rnp, message, 'ML-DSA-65+ED25519')
    end

    it 'exports armored keys without the CRC24 footer' do
      public = key.export_public(with_subkeys: true)
      expect(public.start_with?("-----BEGIN PGP PUBLIC KEY BLOCK-----\r\n")).to be true
      secret = key.export_secret(with_subkeys: true)
      expect(secret.start_with?("-----BEGIN PGP PRIVATE KEY BLOCK-----\r\n")).to be true
      # RFC 9580, section 6.1: no CRC24 footer for version 6 keys
      [public, secret].each do |armored|
        armored.each_line do |line|
          expect(line.chomp.match?(%r{^=[A-Z0-9+/]{4}$})).to be false
        end
      end
    end

    # librnp writes the armor trailer even when it omits the CRC24 footer, so
    # the armored version 6 key can be read back.
    it 'imports the armored export' do
      public = key.export_public(with_subkeys: true)
      expect(public.end_with?("-----END PGP PUBLIC KEY BLOCK-----\r\n")).to be true
      other = Rnp.new
      other.import_keys(input: Rnp::Input.from_string(public))
      imported = other.find_key(fingerprint: key.fingerprint)
      expect(imported.type).to eql 'ML-DSA-65+ED25519'
      expect(imported.subkeys.map(&:type)).to eql ['ML-KEM-768+X25519']
    end
  end

  describe 'the version 6 ML-DSA-65 + Ed25519 sample key of draft-ietf-openpgp-pqc',
           skip: !(pqc_extended && pqc_mldsa65_kem768) do
    let(:rnp) { Rnp.new }
    let(:primary_fingerprint) { 'a3e2e14b6a493ff930fb27321f125e9a6880338be9fb7da3ae065ea65793242f' }
    let(:subkey_fingerprint) { '7dae8fbce23022607167af72a002e774e0ca379a2d7ae072384e1e8fde3265e4' }
    let(:primary) { rnp.find_key(fingerprint: primary_fingerprint) }

    def import_public_key(rnp)
      rnp.import_keys(
        input: Rnp::Input.from_path("#{PQC_DATA}/v6-mldsa-65-sample-pk.asc")
      )
    end

    it 'imports the public key' do
      result = import_public_key(rnp)
      expect(result['keys'].map { |k| k['public'] }).to eql %w[new new]
      expect(result['keys'].map { |k| k['secret'] }).to eql %w[none none]

      expect(primary.type).to eql 'ML-DSA-65+ED25519'
      expect(primary.primary?).to be true
      expect(primary.userids).to eql ['PQC user (Test Key) <pqc-test-key@example.com>']
      expect(primary.secret_key_present?).to be false
      subkey = rnp.find_key(fingerprint: subkey_fingerprint)
      expect(subkey.type).to eql 'ML-KEM-768+X25519'
      expect(subkey.sub?).to be true

      pkts = public_key_packets(primary)
      expect(packet_of(pkts, 'Public Key').slice('version', 'algorithm')).to eql(
        'version' => 6, 'algorithm' => 30
      )
      expect(packet_of(pkts, 'Public Subkey').slice('version', 'algorithm')).to eql(
        'version' => 6, 'algorithm' => 35
      )
      pkts.select { |pkt| pkt['header']['tag.str'] == 'Signature' }.each do |pkt|
        expect(pkt.slice('version', 'algorithm')).to eql('version' => 6, 'algorithm' => 30)
      end
    end

    it 'verifies the sample detached signature of the text Testing' do
      import_public_key(rnp)
      signature = Rnp.parse(
        input: Rnp::Input.from_path("#{PQC_DATA}/v6-mldsa-65-sample-signature.asc")
      ).first
      expect(signature.slice('version', 'algorithm')).to eql('version' => 6, 'algorithm' => 30)
      rnp.detached_verify(
        data: Rnp::Input.from_string("Testing\n"),
        signature: Rnp::Input.from_path("#{PQC_DATA}/v6-mldsa-65-sample-signature.asc")
      )
    end

    it 'decrypts the sample message with the secret key' do
      result = rnp.import_keys(
        input: Rnp::Input.from_path("#{PQC_DATA}/v6-mldsa-65-sample-sk.asc")
      )
      expect(result['keys'].map { |k| k['secret'] }).to eql %w[new new]
      expect(primary.secret_key_present?).to be true

      # the message is encrypted to the ML-KEM-768+X25519 subkey with a
      # version 6 PQC_PKESK
      message = Rnp.parse(input: Rnp::Input.from_path("#{PQC_DATA}/v6-mldsa-65-sample-message.asc"))
      expect(message.first.slice('version', 'algorithm')).to eql('version' => 6, 'algorithm' => 35)
      decrypted = rnp.decrypt(
        input: Rnp::Input.from_path("#{PQC_DATA}/v6-mldsa-65-sample-message.asc")
      )
      expect(decrypted).to eql "Testing\n"

      expect_sign_verify(rnp, primary, 'ML-DSA-65+ED25519')
      expect_encrypt_decrypt(rnp, primary, PQC_CODE_POINTS.fetch('ML-KEM-768+X25519'))
    end
  end

  describe 'a key with a classical and a post-quantum encryption subkey',
           skip: !(pqc_extended && pqc_v6 && pqc_mldsa65_kem768) do
    let(:rnp) { Rnp.new }
    let(:key) do
      key = rnp.generate_eddsa_25519(userid: 'mixed', password: nil)
      rnp.start_generate_subkey(primary: key, type: 'ML-KEM-768+X25519').execute
      rnp.find_key(fingerprint: key.fingerprint)
    end

    it 'prefers the post-quantum subkey on request' do
      expect(key.subkeys.map(&:type).sort).to eql %w[ECDH ML-KEM-768+X25519]

      # ECDH is 18, ML-KEM-768+X25519 is 35
      { false => 18, true => 35 }.each do |prefer_pqc, algorithm|
        output = Rnp::Output.to_string
        enc = rnp.start_encrypt(input: plaintext_input, output: output)
        enc.prefer_pqc = true if prefer_pqc
        enc.add_recipient(key)
        enc.execute
        encrypted = output.string
        pkesk = packet_of(Rnp.parse(input: Rnp::Input.from_string(encrypted)), PQC_PKESK)
        expect(pkesk['algorithm']).to eql algorithm
        expect(rnp.decrypt(input: Rnp::Input.from_string(encrypted))).to eql PQC_PLAINTEXT
      end
    end
  end

  describe 'password-based encryption', skip: !pqc_v6 do
    it 'creates a version 6 SKESK packet on request' do
      rnp = Rnp.new
      output = Rnp::Output.to_string
      enc = rnp.start_encrypt(input: plaintext_input, output: output)
      enc.options = { aead: 'OCB', skesk_v6: true }
      enc.add_password('password')
      enc.execute
      encrypted = output.string
      skesk = packet_of(Rnp.parse(input: Rnp::Input.from_string(encrypted)), PQC_SKESK)
      expect(skesk['version']).to be 6
      rnp.password_provider = 'password'
      expect(rnp.decrypt(input: Rnp::Input.from_string(encrypted))).to eql PQC_PLAINTEXT
    end
  end
end
