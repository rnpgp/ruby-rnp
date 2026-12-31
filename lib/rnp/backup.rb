# frozen_string_literal: true

# (c) 2026 Ribose Inc.

require 'ffi'

require 'rnp/error'
require 'rnp/ffi/librnp'
require 'rnp/output'
require 'rnp/utils'

class Rnp
  # Create a signed and encrypted backup archive of secret keys.
  #
  # The archive is a standard OpenPGP message: the secret keys are
  # concatenated, signed with the signing key and encrypted to the
  # encryption key. It can be restored with {#backup_archive_load}.
  #
  # @param keys [Key, Array<Key>] the secret keys to back up
  # @param signing_key [Key] the key that signs the archive
  # @param encryption_key [Key] the key that encrypts the archive to
  # @param output [Output] the output to write the archive to.
  #   If nil, the result will be returned directly as a String.
  # @param hash [String] the hash algorithm of the signature
  # @param cipher [String] the cipher for the encryption
  # @param aead [String] the AEAD algorithm
  # @return [nil, String]
  def backup_archive_create(keys, signing_key:, encryption_key:,
                            output: nil, hash: nil, cipher: nil, aead: nil)
    keys = [keys] unless keys.is_a?(Array)
    key_ptrs = FFI::MemoryPointer.new(:pointer, keys.size)
    keys.each_with_index do |key, index|
      key_ptrs.put_pointer(index * FFI::Pointer.size, key.ptr)
    end
    params, _buffers = backup_archive_params(hash, cipher, aead)
    Output.default(output) do |output_|
      Rnp.call_ffi(:rnp_backup_archive_create, @ptr, key_ptrs, keys.size,
                   signing_key.ptr, encryption_key.ptr, params, output_.ptr)
    end
  end

  # Load a backup archive created with {#backup_archive_create}.
  #
  # Decrypts the archive with the decryption key, verifies the signature
  # against the public signing key and imports the recovered secret keys
  # into this keyring.
  #
  # @param input [Input] the input to read the archive from
  # @param decryption_key [Key] the secret key the archive is encrypted to
  # @param signing_key [Key] the public key that signed the archive
  # @return [void]
  def backup_archive_load(input:, decryption_key:, signing_key:)
    Rnp.call_ffi(:rnp_backup_archive_load, @ptr, input.ptr,
                 decryption_key.ptr, signing_key.ptr)
  end

  private

  # @api private
  # @return [Array(LibRnp::BackupArchiveParams, Array), Array(nil, Array)]
  #   the parameters (nil for the library defaults) and the character buffers
  #   that have to stay alive while the parameters are in use
  def backup_archive_params(hash, cipher, aead)
    return [nil, []] unless hash || cipher || aead

    buffers = []
    params = LibRnp::BackupArchiveParams.new
    params[:hash] = Rnp.string_buffer(hash, buffers)
    params[:cipher] = Rnp.string_buffer(cipher, buffers)
    params[:aead] = Rnp.string_buffer(aead, buffers)
    [params, buffers]
  end
end
