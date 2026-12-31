# frozen_string_literal: true

# (c) 2018-2020 Ribose Inc.

require 'ffi'

module LibRnp
  # rnp_entropy_encoding_params_t of librnp 0.19.0. Nil pointer fields select
  # the library defaults. The character strings are assigned as
  # FFI::MemoryPointer instances, which the caller has to keep alive while
  # the struct is in use.
  class EntropyEncodingParams < FFI::Struct
    layout :alphabet, :pointer,
           :entropy_bits, :size_t,
           :group_size, :size_t,
           :disable_group_ids, :bool,
           :disable_checksum, :bool,
           :checksum_bits, :size_t,
           :checksum_id, :char,
           :separator, :pointer
  end

  # rnp_backup_archive_params_t of librnp 0.19.0. Nil pointer fields select
  # the library defaults.
  class BackupArchiveParams < FFI::Struct
    layout :hash, :pointer,
           :cipher, :pointer,
           :aead, :pointer
  end

  # Attaches the librnp FFI functions that may be absent from an older
  # library. A missing function is replaced by a stub that raises
  # Rnp::FeatureNotAvailableError, and every entry publishes a
  # HAVE_<FUNCTION> constant so callers can skip the feature.
  module Optional
    FUNCTIONS = {
      # key export
      rnp_key_export: [%i[pointer pointer uint32], :uint32],
      # enarmor/dearmor
      rnp_enarmor: [%i[pointer pointer pointer], :uint32],
      rnp_dearmor: [%i[pointer pointer], :uint32],
      # versioning
      rnp_version_string: [%i[], :string],
      rnp_version_string_full: [%i[], :string],
      rnp_version: [%i[], :uint32],
      rnp_version_for: [%i[uint32 uint32 uint32], :uint32],
      rnp_version_major: [%i[uint32], :uint32],
      rnp_version_minor: [%i[uint32], :uint32],
      rnp_version_patch: [%i[uint32], :uint32],
      # unload keys
      rnp_unload_keys: [%i[pointer uint32], :uint32],
      # remove key
      rnp_key_remove: [%i[pointer uint32], :uint32],
      # key properties
      rnp_key_get_subkey_count: [%i[pointer pointer], :uint32],
      rnp_key_get_subkey_at: [%i[pointer int pointer], :uint32],
      rnp_key_get_alg: [%i[pointer pointer], :uint32],
      rnp_key_get_bits: [%i[pointer pointer], :uint32],
      rnp_key_get_dsa_qbits: [%i[pointer pointer], :uint32],
      rnp_key_get_curve: [%i[pointer pointer], :uint32],
      rnp_key_allows_usage: [%i[pointer string pointer], :uint32],
      # packet dumping
      rnp_key_packets_to_json: [%i[pointer bool uint32 pointer], :uint32],
      rnp_dump_packets_to_json: [%i[pointer uint32 pointer], :uint32],
      # aead
      rnp_op_encrypt_set_aead: [%i[pointer string], :uint32],
      # key generation (op)
      rnp_op_generate_create: [%i[pointer pointer string], :uint32],
      rnp_op_generate_subkey_create: [%i[pointer pointer pointer string],
                                      :uint32],
      rnp_op_generate_set_bits: [%i[pointer uint32], :uint32],
      rnp_op_generate_set_hash: [%i[pointer string], :uint32],
      rnp_op_generate_set_dsa_qbits: [%i[pointer uint32], :uint32],
      rnp_op_generate_set_curve: [%i[pointer string], :uint32],
      rnp_op_generate_set_protection_password: [%i[pointer string], :uint32],
      rnp_op_generate_set_protection_cipher: [%i[pointer string], :uint32],
      rnp_op_generate_set_protection_hash: [%i[pointer string], :uint32],
      rnp_op_generate_set_protection_mode: [%i[pointer string], :uint32],
      rnp_op_generate_set_protection_iterations: [%i[pointer uint32], :uint32],
      rnp_op_generate_add_usage: [%i[pointer string], :uint32],
      rnp_op_generate_clear_usage: [%i[pointer], :uint32],
      rnp_op_generate_set_userid: [%i[pointer string], :uint32],
      rnp_op_generate_set_expiration: [%i[pointer uint32], :uint32],
      rnp_op_generate_add_pref_hash: [%i[pointer string], :uint32],
      rnp_op_generate_clear_pref_hashes: [%i[pointer], :uint32],
      rnp_op_generate_add_pref_compression: [%i[pointer string], :uint32],
      rnp_op_generate_clear_pref_compression: [%i[pointer], :uint32],
      rnp_op_generate_add_pref_cipher: [%i[pointer string], :uint32],
      rnp_op_generate_clear_pref_ciphers: [%i[pointer], :uint32],
      rnp_op_generate_set_pref_keyserver: [%i[pointer pointer], :uint32],
      rnp_op_generate_execute: [%i[pointer], :uint32],
      rnp_op_generate_get_key: [%i[pointer pointer], :uint32],
      rnp_op_generate_destroy: [%i[pointer], :uint32],
      # key generation (shortcuts)
      rnp_generate_key_rsa: [%i[pointer uint32 uint32 string string pointer],
                             :uint32],
      rnp_generate_key_dsa_eg: [%i[pointer uint32 uint32 string string pointer],
                                :uint32],
      rnp_generate_key_ec: [%i[pointer string string string pointer], :uint32],
      # librnp's function name carries the number after an underscore
      # rubocop:disable-next Naming/VariableNumber
      rnp_generate_key_25519: [%i[pointer string string pointer], :uint32],
      rnp_generate_key_sm2: [%i[pointer string string pointer], :uint32],
      rnp_generate_key_ex: [%i[pointer string string uint32 uint32 string string
                               string string pointer], :uint32],
      rnp_calculate_iterations: [%i[string size_t pointer], :uint32],
      # debugging
      rnp_enable_debug: [%i[pointer], :uint32],
      rnp_disable_debug: [%i[], :uint32],
      # guess contents
      rnp_guess_contents: [%i[pointer pointer], :uint32],
      # features
      rnp_supports_feature: [%i[string string pointer], :uint32],
      rnp_supported_features: [%i[string pointer], :uint32],
      # key revocation
      rnp_key_is_revoked: [%i[pointer pointer], :uint32],
      rnp_key_is_compromised: [%i[pointer pointer], :uint32],
      rnp_key_is_retired: [%i[pointer pointer], :uint32],
      rnp_key_is_superseded: [%i[pointer pointer], :uint32],
      rnp_key_get_revocation_reason: [%i[pointer pointer], :uint32],
      # signatures
      rnp_key_get_signature_count: [%i[pointer pointer], :uint32],
      rnp_key_get_signature_at: [%i[pointer size_t pointer], :uint32],
      rnp_signature_get_alg: [%i[pointer pointer], :uint32],
      rnp_signature_get_hash_alg: [%i[pointer pointer], :uint32],
      rnp_signature_get_creation: [%i[pointer pointer], :uint32],
      rnp_signature_get_keyid: [%i[pointer pointer], :uint32],
      rnp_signature_get_signer: [%i[pointer pointer], :uint32],
      rnp_signature_packet_to_json: [%i[pointer uint32 pointer], :uint32],
      rnp_signature_handle_destroy: [%i[pointer], :uint32],
      rnp_op_verify_signature_get_handle: [%i[pointer pointer], :uint32],
      # signature validation errors
      rnp_signature_error_count: [%i[pointer pointer], :uint32],
      rnp_signature_error_at: [%i[pointer size_t pointer], :uint32],
      # key uids
      rnp_key_get_uid_handle_at: [%i[pointer size_t pointer], :uint32],
      rnp_uid_is_revoked: [%i[pointer pointer], :uint32],
      rnp_uid_handle_destroy: [%i[pointer], :uint32],
      rnp_uid_get_signature_count: [%i[pointer pointer], :uint32],
      rnp_uid_get_signature_at: [%i[pointer size_t pointer], :uint32],
      # key properties
      rnp_key_get_creation: [%i[pointer pointer], :uint32],
      rnp_key_get_expiration: [%i[pointer pointer], :uint32],
      rnp_key_get_primary_grip: [%i[pointer pointer], :uint32],
      # output
      rnp_output_write: [%i[pointer pointer size_t pointer], :uint32],
      # import
      rnp_import_keys: [%i[pointer pointer uint32 pointer], :uint32],
      rnp_import_signatures: [%i[pointer pointer uint32 pointer], :uint32],
      # security profile
      rnp_add_security_rule: [%i[pointer string string uint32 uint64 uint32],
                              :uint32],
      rnp_get_security_rule: [%i[pointer string string uint64 pointer pointer
                                 pointer], :uint32],
      rnp_remove_security_rule: [%i[pointer string string uint32 uint32 uint64
                                    pointer], :uint32],
      rnp_get_security_rule_count: [%i[pointer pointer], :uint32],
      rnp_get_security_rule_at: [%i[pointer size_t pointer pointer pointer pointer
                                    pointer], :uint32],
      rnp_is_fips_mode_enabled: [%i[pointer pointer], :uint32],
      rnp_set_timestamp: [%i[pointer uint64], :uint32],
      # crypto backend information
      rnp_backend_string: [%i[], :string],
      rnp_backend_version: [%i[], :string],
      # password requesting via the ffi's password provider
      rnp_request_password: [%i[pointer pointer string pointer], :uint32],
      # secure buffer clearing
      rnp_buffer_clear: [%i[pointer size_t], :void],
      # verification flags and format
      rnp_op_verify_set_flags: [%i[pointer uint32], :uint32],
      rnp_op_verify_get_format: [%i[pointer pointer], :uint32],
      # verification recipients
      rnp_op_verify_get_recipient_count: [%i[pointer pointer], :uint32],
      rnp_op_verify_get_used_recipient: [%i[pointer pointer], :uint32],
      rnp_op_verify_get_recipient_at: [%i[pointer size_t pointer], :uint32],
      rnp_recipient_get_keyid: [%i[pointer pointer], :uint32],
      rnp_recipient_get_alg: [%i[pointer pointer], :uint32],
      # verification password-based (symenc) entries
      rnp_op_verify_get_symenc_count: [%i[pointer pointer], :uint32],
      rnp_op_verify_get_used_symenc: [%i[pointer pointer], :uint32],
      rnp_op_verify_get_symenc_at: [%i[pointer size_t pointer], :uint32],
      rnp_symenc_get_cipher: [%i[pointer pointer], :uint32],
      rnp_symenc_get_aead_alg: [%i[pointer pointer], :uint32],
      rnp_symenc_get_hash_alg: [%i[pointer pointer], :uint32],
      rnp_symenc_get_s2k_type: [%i[pointer pointer], :uint32],
      rnp_symenc_get_s2k_iterations: [%i[pointer pointer], :uint32],
      # signature properties
      rnp_signature_get_type: [%i[pointer pointer], :uint32],
      rnp_signature_get_expiration: [%i[pointer pointer], :uint32],
      rnp_signature_get_features: [%i[pointer pointer], :uint32],
      rnp_signature_get_key_flags: [%i[pointer pointer], :uint32],
      rnp_signature_get_key_expiration: [%i[pointer pointer], :uint32],
      rnp_signature_get_primary_uid: [%i[pointer pointer], :uint32],
      rnp_signature_get_key_server: [%i[pointer pointer], :uint32],
      rnp_signature_get_key_server_prefs: [%i[pointer pointer], :uint32],
      rnp_signature_get_key_fprint: [%i[pointer pointer], :uint32],
      rnp_signature_get_revoker: [%i[pointer pointer], :uint32],
      rnp_signature_get_revocation_reason: [%i[pointer pointer pointer], :uint32],
      rnp_signature_get_trust_level: [%i[pointer pointer pointer], :uint32],
      rnp_signature_get_preferred_alg_count: [%i[pointer pointer], :uint32],
      rnp_signature_get_preferred_alg: [%i[pointer size_t pointer], :uint32],
      rnp_signature_get_preferred_hash_count: [%i[pointer pointer], :uint32],
      rnp_signature_get_preferred_hash: [%i[pointer size_t pointer], :uint32],
      rnp_signature_get_preferred_zalg_count: [%i[pointer pointer], :uint32],
      rnp_signature_get_preferred_zalg: [%i[pointer size_t pointer], :uint32],
      rnp_signature_is_valid: [%i[pointer uint32], :uint32],
      rnp_signature_export: [%i[pointer pointer uint32], :uint32],
      rnp_signature_remove: [%i[pointer pointer], :uint32],
      # signature subpackets
      rnp_signature_subpacket_count: [%i[pointer pointer], :uint32],
      rnp_signature_subpacket_at: [%i[pointer size_t pointer], :uint32],
      rnp_signature_subpacket_find: [%i[pointer uint8 bool size_t pointer],
                                     :uint32],
      rnp_signature_subpacket_info: [%i[pointer pointer pointer pointer],
                                     :uint32],
      rnp_signature_subpacket_data: [%i[pointer pointer pointer], :uint32],
      rnp_signature_subpacket_destroy: [%i[pointer], :uint32],
      # key signature creation/editing
      rnp_key_certification_create: [%i[pointer pointer string pointer], :uint32],
      rnp_key_direct_signature_create: [%i[pointer pointer pointer], :uint32],
      rnp_key_revocation_signature_create: [%i[pointer pointer pointer], :uint32],
      rnp_key_signature_set_hash: [%i[pointer string], :uint32],
      rnp_key_signature_set_creation: [%i[pointer uint32], :uint32],
      rnp_key_signature_set_key_flags: [%i[pointer uint32], :uint32],
      rnp_key_signature_set_key_expiration: [%i[pointer uint32], :uint32],
      rnp_key_signature_set_features: [%i[pointer uint32], :uint32],
      rnp_key_signature_add_preferred_alg: [%i[pointer string], :uint32],
      rnp_key_signature_add_preferred_hash: [%i[pointer string], :uint32],
      rnp_key_signature_add_preferred_zalg: [%i[pointer string], :uint32],
      rnp_key_signature_set_primary_uid: [%i[pointer bool], :uint32],
      rnp_key_signature_set_key_server: [%i[pointer string], :uint32],
      rnp_key_signature_set_key_server_prefs: [%i[pointer uint32], :uint32],
      rnp_key_signature_set_revocation_reason: [%i[pointer string string],
                                                :uint32],
      rnp_key_signature_set_revoker: [%i[pointer pointer uint32], :uint32],
      rnp_key_signature_set_trust_level: [%i[pointer uint8 uint8], :uint32],
      rnp_key_signature_sign: [%i[pointer], :uint32],
      rnp_key_remove_signatures: [%i[pointer uint32 pointer pointer], :uint32],
      # key properties
      rnp_key_get_version: [%i[pointer pointer], :uint32],
      rnp_key_is_expired: [%i[pointer pointer], :uint32],
      rnp_key_is_valid: [%i[pointer pointer], :uint32],
      rnp_key_valid_till: [%i[pointer pointer], :uint32],
      rnp_key_valid_till64: [%i[pointer pointer], :uint32],
      rnp_key_get_revoker_count: [%i[pointer pointer], :uint32],
      rnp_key_get_revoker_at: [%i[pointer size_t pointer], :uint32],
      rnp_key_get_primary_fprint: [%i[pointer pointer], :uint32],
      rnp_key_get_protection_type: [%i[pointer pointer], :uint32],
      rnp_key_get_protection_mode: [%i[pointer pointer], :uint32],
      rnp_key_get_protection_cipher: [%i[pointer pointer], :uint32],
      rnp_key_get_protection_hash: [%i[pointer pointer], :uint32],
      rnp_key_get_protection_iterations: [%i[pointer pointer], :uint32],
      rnp_key_get_revocation_signature: [%i[pointer pointer], :uint32],
      # key generation (op)
      rnp_op_generate_set_request_password: [%i[pointer bool], :uint32],
      # encryption flags
      rnp_op_encrypt_set_flags: [%i[pointer uint32], :uint32],
      # armor output
      rnp_output_to_armor: [%i[pointer pointer string], :uint32],
      rnp_output_armor_set_line_length: [%i[pointer size_t], :uint32],
      # output finalization
      rnp_output_finish: [%i[pointer], :uint32],
      # packet dumping (human-readable)
      rnp_dump_packets_to_output: [%i[pointer pointer uint32], :uint32],
      # stdio convenience streams
      rnp_input_from_stdin: [%i[pointer], :uint32],
      rnp_output_to_stdout: [%i[pointer], :uint32],
      # Curve25519 secret key bit tweaking
      rnp_key_25519_bits_tweak: [%i[pointer], :uint32],
      rnp_key_25519_bits_tweaked: [%i[pointer pointer], :uint32],
      # RFC 9580 version 6 keys and post-quantum encryption. librnp exports
      # these only from a build with the crypto refresh
      # (-DENABLE_CRYPTO_REFRESH=On) or with post-quantum cryptography
      # (-DENABLE_PQC=On).
      rnp_op_generate_set_v6_key: [%i[pointer], :uint32],
      rnp_op_encrypt_enable_pkesk_v6: [%i[pointer], :uint32],
      rnp_op_encrypt_enable_skesk_v6: [%i[pointer], :uint32],
      rnp_op_encrypt_prefer_pqc_enc_subkey: [%i[pointer], :uint32],
      # librnp 0.19.0: decompression limit of verification, human-readable
      # entropy encoding and signed-and-encrypted backup archives
      rnp_op_verify_set_output_limit: [%i[pointer uint64], :uint32],
      rnp_backup_archive_create: [
        %i[pointer pointer size_t pointer pointer pointer pointer], :uint32
      ],
      rnp_backup_archive_load: [%i[pointer pointer pointer pointer], :uint32],
      rnp_entropy_encode_human_readable: [%i[pointer pointer pointer pointer],
                                          :uint32],
      rnp_entropy_decode_human_readable: [%i[string pointer pointer], :uint32],
      rnp_entropy_encoding_validate: [%i[string pointer], :uint32]
    }.freeze

    def self.attach!
      FUNCTIONS.each do |name, signature|
        present = !LibRnp.ffi_libraries[0].find_function(name.to_s).nil?
        if present
          LibRnp.attach_function name, signature[0], signature[1]
        else
          LibRnp.define_singleton_method(name) do |*|
            raise Rnp::FeatureNotAvailableError, name
          end
        end
        LibRnp.const_set("HAVE_#{name.upcase}", present)
      end
    end
  end
end
