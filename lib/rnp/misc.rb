# frozen_string_literal: true

# (c) 2018-2020 Ribose Inc.

require "json"
require 'ffi'

require 'rnp/utils'
require 'rnp/ffi/librnp'

class Rnp
  # Get the default homedir for RNP.
  #
  # @return [String]
  def self.default_homedir
    pptr = FFI::MemoryPointer.new(:pointer)
    Rnp.call_ffi(:rnp_get_default_homedir, pptr)
    begin
      phomedir = pptr.read_pointer
      phomedir.read_string unless phomedir.null?
    ensure
      LibRnp.rnp_buffer_destroy(phomedir)
    end
  end

  # Attempt to detect information about a homedir.
  #
  # @param homedir [String] the homedir
  # @return [Hash<Symbol>]
  #   * :public [Hash<Symbol>]
  #     * :format [String]
  #     * :path [String]
  #   * :secret [Hash<Symbol>]
  #     * :format [String]
  #     * :path [String]
  def self.homedir_info(homedir)
    pptrs = FFI::MemoryPointer.new(:pointer, 4)
    Rnp.call_ffi(:rnp_detect_homedir_info, homedir, pptrs[0], pptrs[1],
                 pptrs[2], pptrs[3])
    ptrs = (0..3).collect { |i| pptrs[i] }.map(&:read_pointer)
    return if ptrs.all?(&:null?)
    {
      public: {
        format: ptrs[0].read_string,
        path: ptrs[1].read_string
      },
      secret: {
        format: ptrs[2].read_string,
        path: ptrs[3].read_string
      }
    }
  ensure
    ptrs&.each { |ptr| LibRnp.rnp_buffer_destroy(ptr) }
  end

  # Attempt to detect the format of a key.
  #
  # @param key_data [String] the key data
  # @return [String]
  def self.key_format(key_data)
    pptr = FFI::MemoryPointer.new(:pointer)
    data = FFI::MemoryPointer.from_data(key_data)
    Rnp.call_ffi(:rnp_detect_key_format, data, data.size, pptr)
    begin
      pformat = pptr.read_pointer
      pformat.read_string unless pformat.null?
    ensure
      LibRnp.rnp_buffer_destroy(pformat)
    end
  end

  # Add ASCII Armor to data.
  #
  # @param input [Input] the input to read data from
  # @param output [Output] the output to write the armored
  #   data to. If nil, the result will be returned directly
  #   as a String.
  # @param type [String] the armor type. Valid values include:
  #   * message
  #   * public key
  #   * secret key
  #   * signature
  #   * cleartext
  #   * nil (try to guess the type)
  # @return [nil, String]
  def self.enarmor(input:, output: nil, type: nil)
    Output.default(output) do |output_|
      Rnp.call_ffi(:rnp_enarmor, input.ptr, output_.ptr, type)
    end
  end

  # Remove ASCII Armor from data.
  #
  # @param input [Input] the input to read the ASCII-Armored data from
  # @param output [Output] the output to write the dearmored data to. If
  #   nil, the result will be returned directly as a String.
  # @return [nil, String]
  def self.dearmor(input:, output: nil)
    Output.default(output) do |output_|
      Rnp.call_ffi(:rnp_dearmor, input.ptr, output_.ptr)
    end
  end

  # Get the version of the rnp library as a string.
  #
  # @return [String]
  def self.version_string
    LibRnp.rnp_version_string
  end

  # Get the name of the cryptographic backend library (e.g. 'Botan' or
  # 'OpenSSL').
  #
  # @return [String]
  def self.backend_string
    LibRnp.rnp_backend_string
  end

  # Get the version of the cryptographic backend library.
  #
  # @return [String]
  def self.backend_version
    LibRnp.rnp_backend_version
  end

  # Get the detailed version of the rnp library as a string.
  #
  # @return [String]
  def self.version_string_full
    LibRnp.rnp_version_string_full
  end

  # Get the version stamp of the rnp library as an unsigned
  # 32-bit integer. This number can be compared against other
  # stamps generated with {version_for}.
  #
  # @return [Integer]
  def self.version(str = nil)
    if str.nil?
      LibRnp.rnp_version
    else
      LibRnp.rnp_version_for(*str.split('.').map(&:to_i))
    end
  end

  # Encode the given major, minor, and patch numbers into a version
  # stamp.
  #
  # @return [Integer]
  def self.version_for(major, minor, patch)
    LibRnp.rnp_version_for(major, minor, patch)
  end

  # Extract the major version component from the given version stamp.
  #
  # @return [Integer]
  def self.version_major(version)
    LibRnp.rnp_version_major(version)
  end

  # Extract the minor version component from the given version stamp.
  #
  # @return [Integer]
  def self.version_minor(version)
    LibRnp.rnp_version_minor(version)
  end

  # Extract the patch version component from the given version stamp.
  #
  # @return [Integer]
  def self.version_patch(version)
    LibRnp.rnp_version_patch(version)
  end

  # Retrieve the commit time of the latest commit.
  #
  # This will return 0 for release/non-master builds.
  #
  # @return [Integer]
  def self.commit_time
    LibRnp.rnp_version_commit_timestamp
  end

  # Parse OpenPGP data to JSON.
  #
  # @param input [Input] the input to read the data
  # @param mpi [Boolean] if true then MPIs will be included
  # @param raw [Boolean] if true then raw bytes will be included
  # @param grip [Boolean] if true then grips will be included
  # @return [Array]
  def self.parse(input:, mpi: false, raw: false, grip: false)
    flags = 0
    flags |= LibRnp::RNP_JSON_DUMP_MPI if mpi
    flags |= LibRnp::RNP_JSON_DUMP_RAW if raw
    flags |= LibRnp::RNP_JSON_DUMP_GRIP if grip
    pptr = FFI::MemoryPointer.new(:pointer)
    Rnp.call_ffi(:rnp_dump_packets_to_json, input.ptr, flags, pptr)
    begin
      pjson = pptr.read_pointer
      JSON.parse(pjson.read_string) unless pjson.null?
    ensure
      LibRnp.rnp_buffer_destroy(pjson)
    end
  end

  # Dump OpenPGP packet information in human-readable format.
  #
  # @param input [Input] the input to read the data
  # @param output [Output] the output to write the dump to. If nil, the
  #   result will be returned directly as a String.
  # @param mpi [Boolean] if true then MPIs will be included
  # @param raw [Boolean] if true then raw bytes will be included
  # @param grip [Boolean] if true then grips will be included
  # @return [nil, String]
  def self.dump_packets(input:, output: nil, mpi: false, raw: false,
                        grip: false)
    flags = 0
    flags |= LibRnp::RNP_DUMP_MPI if mpi
    flags |= LibRnp::RNP_DUMP_RAW if raw
    flags |= LibRnp::RNP_DUMP_GRIP if grip
    Output.default(output) do |output_|
      Rnp.call_ffi(:rnp_dump_packets_to_output, input.ptr, output_.ptr,
                   flags)
    end
  end

  # Calculate s2k iterations
  #
  # @param hash [String] the hash algorithm to use
  # @param msec [Integer] the desired number of milliseconds
  # @return [Integer]
  def self.s2k_iterations(hash:, msec:)
    piters = FFI::MemoryPointer.new(:size_t)
    Rnp.call_ffi(:rnp_calculate_iterations, hash, msec, piters)
    piters.read(:size_t)
  end

  # Build the parameters of the human-readable entropy encoding. Nil and
  # false fields select the library defaults.
  #
  # @api private
  # @return [Array(LibRnp::EntropyEncodingParams, Array)] the parameters and
  #   the character buffers that have to stay alive while the parameters are
  #   in use
  def self.entropy_encoding_params(alphabet: nil,
                                   entropy_bits: 0,
                                   group_size: 0,
                                   disable_group_ids: false,
                                   disable_checksum: false,
                                   checksum_bits: 0,
                                   checksum_id: nil,
                                   separator: nil)
    buffers = []
    params = LibRnp::EntropyEncodingParams.new
    params[:alphabet] = string_buffer(alphabet, buffers)
    params[:entropy_bits] = entropy_bits
    params[:group_size] = group_size
    params[:disable_group_ids] = disable_group_ids
    params[:disable_checksum] = disable_checksum
    params[:checksum_bits] = checksum_bits
    params[:checksum_id] = checksum_id ? checksum_id.ord : 0
    params[:separator] = string_buffer(separator, buffers)
    [params, buffers]
  end

  # @api private
  def self.string_buffer(value, buffers)
    return nil if value.nil?
    buffer = FFI::MemoryPointer.from_string(value)
    buffers << buffer
    buffer
  end

  # Generate entropy and return it in the human-readable form of librnp
  # 0.19.0.
  #
  # The first string of the result is the structured form with groups and
  # a checksum, suitable for display to a human. The second is the flat
  # form, suitable as a passphrase.
  #
  # @param alphabet [String] the alphabet of the entropy characters
  # @param entropy_bits [Integer] the number of entropy bits (0 = 256)
  # @param group_size [Integer] the characters per group (0 = 4)
  # @param disable_group_ids [Boolean] omit the group identifiers
  # @param disable_checksum [Boolean] omit the checksum line
  # @param checksum_bits [Integer] the number of checksum bits (0 = 16)
  # @param checksum_id [String] the identifier of the checksum line
  # @param separator [String] the separator between groups
  # @return [Array<String, String>] the structured and the flat form
  def entropy_encode_human_readable(**options)
    params, _buffers = Rnp.entropy_encoding_params(**options)
    pstructured = FFI::MemoryPointer.new(:pointer)
    pflat = FFI::MemoryPointer.new(:pointer)
    structured = nil
    flat = nil
    begin
      Rnp.call_ffi(:rnp_entropy_encode_human_readable,
                   @ptr, params, pstructured, pflat)
      structured = pstructured.read_pointer
      flat = pflat.read_pointer
      [
        structured.null? ? nil : structured.read_string,
        flat.null? ? nil : flat.read_string
      ]
    ensure
      LibRnp.rnp_buffer_destroy(structured)
      LibRnp.rnp_buffer_destroy(flat)
    end
  end

  # Decode a structured human-readable entropy string and return the flat
  # passphrase form. The checksum is validated.
  #
  # @param structured [String] the structured form
  # @param options (see #entropy_encode_human_readable)
  # @return [String]
  def self.entropy_decode_human_readable(structured, **options)
    params, _buffers = entropy_encoding_params(**options)
    pflat = FFI::MemoryPointer.new(:pointer)
    flat = nil
    begin
      Rnp.call_ffi(:rnp_entropy_decode_human_readable, structured, params, pflat)
      flat = pflat.read_pointer
      flat.null? ? nil : flat.read_string
    ensure
      LibRnp.rnp_buffer_destroy(flat)
    end
  end

  # Check the checksum of a structured human-readable entropy string
  # without extracting the flat form. Raises if the checksum is invalid.
  #
  # @param structured [String] the structured form
  # @param options (see #entropy_encode_human_readable)
  # @return [Boolean] true when the checksum is valid
  def self.entropy_encoding_valid?(structured, **options)
    params, _buffers = entropy_encoding_params(**options)
    Rnp.call_ffi(:rnp_entropy_encoding_validate, structured, params)
    true
  end

  # Enable debugging
  #
  # @param file [String] the file to enable debugging for (or nil for all)
  # @return [void]
  def self.enable_debug(file = nil)
    Rnp.call_ffi(:rnp_enable_debug, file)
  end

  # Disable previously-enabled debugging
  #
  # @return [void]
  def self.disable_debug
    Rnp.call_ffi(:rnp_disable_debug)
  end

  # Guess the contents of an input
  #
  # @param input [Input]
  # @return [String] the guessed content type (or 'unknown'), which may be
  #   used with {enarmor}
  def self.guess_contents(input)
    pptr = FFI::MemoryPointer.new(:pointer)
    Rnp.call_ffi(:rnp_guess_contents, input.ptr, pptr)
    begin
      presult = pptr.read_pointer
      presult.read_string unless presult.null?
    ensure
      LibRnp.rnp_buffer_destroy(presult)
    end
  end

  # Check if a specific feature is supported
  #
  # @param type [String] the type of feature ('symmetric algorithm', ...)
  # @param name [String] the specific feature ('CAST5', ...)
  # @return [Boolean]
  def self.supports?(type, name)
    presult = FFI::MemoryPointer.new(:bool)
    Rnp.call_ffi(:rnp_supports_feature, type, name, presult)
    presult.read(:bool)
  end

  # Get a list of supported features (by type)
  #
  # @param type [String] the type of feature ('symmetric algorithm', ...)
  # @return [Array]
  def self.supported_features(type)
    pptr = FFI::MemoryPointer.new(:pointer)
    Rnp.call_ffi(:rnp_supported_features, type, pptr)
    begin
      presult = pptr.read_pointer
      JSON.parse(presult.read_string) unless presult.null?
    ensure
      LibRnp.rnp_buffer_destroy(presult)
    end
  end

  # @api private
  FEATURES = {
    # Support for setting hash, creation, and expiration time for individual
    # signatures in a sign operation. Older versions of rnp returned a
    # "not implemented" error.
    "per-signature-opts" => Rnp.version > Rnp.version("0.11.0") ||
      Rnp.commit_time >= 1546035818,
    # Correct grip calculation for Elgamal/DSA keys. This was actually before
    # the commit timestamp API was added, so this isn't accurate in one case.
    "dsa-elg-grip-calc" => Rnp.version > Rnp.version("0.11.0") ||
      Rnp.commit_time >= 1538219020,
    # Input reader callback signature was changed:
    # ssize_t(void *app_ctx, void *buf, size_t len)
    # bool(void *app_ctx, void *buf, size_t len, size_t *read)
    "input-reader-cb-no-ssize_t" => Rnp.version >= Rnp.version("0.14.0") ||
      Rnp.commit_time >= 1585833163,
    # Behavior on primary userid retrieveing was changed:
    # Now userid is not considered as primary if it is revoked/expired/etc.
    "primary-userid-must-be-valid" => Rnp.version >= Rnp.version("0.14.0") ||
      Rnp.commit_time >= 1605875599,
    # Behavior was changed in v0.15.2 (issue #1509):
    # userid is valid even if key expiration in userid expiration expires key.
    "relax-userid-validity-checks" => Rnp.version >= Rnp.version("0.15.2") ||
      Rnp.commit_time >= 1624526708,
    # Behavior on default key expiration time was changed:
    # Now default key expiration time is 2 years
    "default-key-expiration-2-years" => Rnp.version >= Rnp.version("0.16.1") ||
      Rnp.commit_time >= 1645578982,
    # Behaviour on signature validation was changed:
    # Now at least one valid signature is required for success
    "require-single-valid-signature" => Rnp.version >= Rnp.version("0.16.1") ||
      Rnp.commit_time >= 1661781294,
    # rnp_signature_is_valid() was extended to return the validation status
    # of document signatures and to revalidate key signatures
    # (RNP_SIGNATURE_REVALIDATE).
    "signature-validity-status" => Rnp.version >= Rnp.version("0.18.0") ||
      Rnp.commit_time >= 1742391792,
  }.freeze

  def self.has?(feature)
    raise ArgumentError unless FEATURES.include?(feature)
    FEATURES[feature]
  end
end # class
