# frozen_string_literal: true

# (c) 2018 Ribose Inc.

require 'set'

require 'ffi'

require 'rnp/error'
require 'rnp/ffi/librnp'
require 'rnp/utils'

class Rnp
  # Encryption operation
  class Encrypt
    # @api private
    attr_reader :ptr

    # @api private
    def initialize(ptr, input = nil, output = nil)
      raise Rnp::Error, 'NULL pointer' if ptr.null?
      @ptr = FFI::AutoPointer.new(ptr, self.class.method(:destroy))
      # retain the input and output so they are not garbage collected
      # before the operation is executed
      @input = input
      @output = output
    end

    # @api private
    def self.destroy(ptr)
      LibRnp.rnp_op_encrypt_destroy(ptr)
    end

    def inspect
      Rnp.inspect_ptr(self)
    end

    # Add a recipient.
    #
    # @param recipient [Key] the recipient
    # @return [self]
    def add_recipient(recipient)
      Rnp.call_ffi(:rnp_op_encrypt_add_recipient, @ptr, recipient.ptr)
      self
    end

    # Add a signer.
    #
    # @param signer [Key] the signer
    # @param [Hash] opts set several options in one place
    # @option opts [String] :hash (see #hash=)
    # @option opts [Time] :creation_time (see #creation_time=)
    # @option opts [Time] :expiration_time (see #expiration_time=)
    # @return [self]
    def add_signer(signer, opts = {})
      pptr = FFI::MemoryPointer.new(:pointer)
      Rnp.call_ffi(:rnp_op_encrypt_add_signature, @ptr, signer.ptr, pptr)
      psig = pptr.read_pointer
      Sign.set_signature_options(
        psig,
        **opts,
      )
      self
    end

    # Add a password.
    #
    # @param password [String] the password
    # @param s2k_hash [String] the hash algorithm to use for the
    #   string-to-key key derivation.
    # @param s2k_iterations [Integer] the number of iterations for the
    #   string-to-key key derivation. A value of 0 will choose
    #   a default.
    # @param s2k_cipher [String] the cipher algorithm used to wrap the key.
    # @note This is a separate cipher from the one used to encrypt the main
    #   payload/stream (see {#cipher=}). This cipher may not be used in all
    #   circumstances. For example, when encrypting with *only* a password
    #   (no public keys), this cipher would generally not be used.
    #   When encrypting with a combination of one or more passwords and one
    #   or more public keys, this cipher would generally be used.
    # @return [self]
    def add_password(password, s2k_hash: nil, s2k_iterations: 0,
                     s2k_cipher: nil)
      Rnp.call_ffi(:rnp_op_encrypt_add_password, @ptr, password, s2k_hash,
                   s2k_iterations, s2k_cipher)
      self
    end

    # Set a group of options.
    #
    # @note Some options are related to signatures and will have no effect if
    # there are no signers.
    #
    # @param [Hash] opts set several options in one place
    # @option opts [Boolean] :armored (see #armored=)
    # @option opts [String] :compression (see #compression=)
    # @option opts [String] :cipher (see #cipher=)
    # @option opts [String] :hash (see #hash=)
    # @option opts [Time] :creation_time (see #creation_time=)
    # @option opts [Time] :expiration_time (see #expiration_time=)
    # @option opts [Boolean] :pkesk_v6 (see #pkesk_v6=)
    # @option opts [Boolean] :skesk_v6 (see #skesk_v6=)
    # @option opts [Boolean] :prefer_pqc (see #prefer_pqc=)
    def options=(opts)
      %i{armored compression cipher aead hash creation_time
         expiration_time pkesk_v6 skesk_v6 prefer_pqc}.each do |prop|
        value = opts[prop]
        send("#{prop}=", value) unless value.nil?
      end
    end

    # Set whether to create version 6 Public-Key Encrypted Session Key
    # packets.
    #
    # This results in a version 2 SEIPD packet, as RFC 9580 specifies, where
    # the recipients allow it. Off by default.
    #
    # @note This requires a librnp build with the crypto refresh enabled.
    #
    # @param pkesk_v6 [Boolean] true to create version 6 PKESK packets
    def pkesk_v6=(pkesk_v6)
      Rnp.call_ffi(:rnp_op_encrypt_enable_pkesk_v6, @ptr) if pkesk_v6
    end

    # Set whether to create version 6 Symmetric-Key Encrypted Session Key
    # packets.
    #
    # This results in a version 2 SEIPD packet where an AEAD algorithm is
    # chosen. Off by default.
    #
    # @note This requires a librnp build with the crypto refresh enabled.
    #
    # @param skesk_v6 [Boolean] true to create version 6 SKESK packets
    def skesk_v6=(skesk_v6)
      Rnp.call_ffi(:rnp_op_encrypt_enable_skesk_v6, @ptr) if skesk_v6
    end

    # Set whether to prefer post-quantum encryption subkeys over classical
    # ones.
    #
    # The recipient is selected when {#add_recipient} is called, so this must
    # be set first. Off by default.
    #
    # @note This requires a librnp build with post-quantum cryptography
    #   enabled.
    #
    # @param prefer_pqc [Boolean] true to prefer post-quantum subkeys
    def prefer_pqc=(prefer_pqc)
      Rnp.call_ffi(:rnp_op_encrypt_prefer_pqc_enc_subkey, @ptr) if prefer_pqc
    end

    # Set whether the output will be ASCII-armored.
    #
    # @param armored [Boolean] true if the output should be
    #        ASCII-armored, false otherwise.
    def armored=(armored)
      Rnp.call_ffi(:rnp_op_encrypt_set_armor, @ptr, armored)
    end

    # Set the compression algorithm and level.
    #
    # @param [Hash<Symbol>] compression
    # @option compression [String] :algorithm the compression algorithm
    #   (bzip2, etc)
    # @option compression [Integer] :level the compression level. This should
    #   generally be between 0 (no compression) and 9 (best compression).
    def compression=(compression)
      if !compression.is_a?(Hash) || Set.new(compression.keys) != Set.new(%i[algorithm level])
        raise ArgumentError,
              'Compression option must be of the form: {algorithm: \'zlib\', level: 5}'
      end
      Rnp.call_ffi(:rnp_op_encrypt_set_compression, @ptr,
                   compression[:algorithm], compression[:level])
    end

    # Set the cipher used to encrypt the input.
    #
    # @param cipher [String] the cipher algorithm name
    def cipher=(cipher)
      Rnp.call_ffi(:rnp_op_encrypt_set_cipher, @ptr, cipher)
    end

    # Set the AEAD algorithm for encryption.
    #
    # @param mode [String] the AEAD algorithm to use for encryption
    def aead=(mode)
      Rnp.call_ffi(:rnp_op_encrypt_set_aead, @ptr, mode.to_s)
    end

    # Set the hash algorithm used for calculating signatures.
    #
    # @note This is only valid when there is one or more signer.
    #
    # @param hash [String] the hash algorithm name
    def hash=(hash)
      Rnp.call_ffi(:rnp_op_encrypt_set_hash, @ptr, hash)
    end

    # Set the creation time for signatures.
    #
    # @note This is only valid when there is one or more signer.
    #
    # @param creation_time [Time, Integer] the creation time to use for all
    #   signatures. As an integer, this is the number of seconds
    #   since the unix epoch.
    def creation_time=(creation_time)
      creation_time = Rnp.uint32_seconds(creation_time, 'creation_time')
      Rnp.call_ffi(:rnp_op_encrypt_set_creation_time, @ptr, creation_time)
    end

    # Set the expiration time for signatures.
    #
    # @note This is only valid when there is one or more signer.
    #
    # @param expiration_time [Integer] the lifetime of the signatures, as the number
    #        of seconds. The actual expiration date/time is the creation time
    #        plus this value. A value of 0 will create signatures that do not
    #        expire.
    def expiration_time=(expiration_time)
      expiration_time = Rnp.uint32_seconds(expiration_time, 'expiration_time')
      Rnp.call_ffi(:rnp_op_encrypt_set_expiration_time, @ptr,
                   expiration_time)
    end

    # Set additional encryption flags.
    #
    # @param flags [Integer] OR-ed combination of the LibRnp::RNP_ENCRYPT_*
    #   constants. Currently only LibRnp::RNP_ENCRYPT_NOWRAP is supported:
    #   it disables wrapping the data in a literal data packet, allowing to
    #   encrypt already signed data.
    def flags=(flags)
      Rnp.call_ffi(:rnp_op_encrypt_set_flags, @ptr, flags)
    end

    # Set the internally stored file name for the data being encrypted.
    #
    # @param file_name [String] the file name. May be an empty string.
    #   The special value '_CONSOLE' may have specific processing (see
    #   RFC 4880 for the details).
    def file_name=(file_name)
      Rnp.call_ffi(:rnp_op_encrypt_set_file_name, @ptr, file_name)
    end

    # Set the internally stored file modification date for the data being
    # encrypted.
    #
    # @param file_mtime [Time, Integer] the modification date. As an
    #   integer, this is the number of seconds since the unix epoch.
    def file_mtime=(file_mtime)
      file_mtime = Rnp.uint32_seconds(file_mtime, 'file_mtime')
      Rnp.call_ffi(:rnp_op_encrypt_set_file_mtime, @ptr, file_mtime)
    end

    # Set the chunk length for AEAD mode, via the number of chunk size
    # bits (see the OpenPGP AEAD specification).
    #
    # @note This is only valid when an AEAD algorithm is used (see
    #   {#aead=}).
    #
    # @param bits [Integer] the number of bits (0..16)
    def aead_bits=(bits)
      Rnp.call_ffi(:rnp_op_encrypt_set_aead_bits, @ptr, bits)
    end

    # Execute the operation.
    #
    # This should only be called once.
    #
    # @return [void]
    def execute
      Rnp.call_ffi(:rnp_op_encrypt_execute, @ptr)
    end
  end # class
end # class
