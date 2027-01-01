# frozen_string_literal: true

# (c) 2018 Ribose Inc.

require 'ffi'

require 'rnp/error'
require 'rnp/ffi/librnp'
require 'rnp/utils'

class Rnp
  # Signing operation
  class Sign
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
      LibRnp.rnp_op_sign_destroy(ptr)
    end

    def inspect
      Rnp.inspect_ptr(self)
    end

    # Add a signer.
    #
    # @note The optional (per-signature) options here are not supported by RNP
    #   internally at the time of this writing.
    #
    # @param [Hash] opts set several options in one place
    # @option opts [Key] :signer the signer
    # @option opts [String] :hash (see #hash=)
    # @option opts [Time] :creation_time (see #creation_time=)
    # @option opts [Time] :expiration_time (see #expiration_time=)
    # @return [self]
    def add_signer(signer, opts = {})
      pptr = FFI::MemoryPointer.new(:pointer)
      Rnp.call_ffi(:rnp_op_sign_add_signature, @ptr, signer.ptr, pptr)
      psig = pptr.read_pointer
      self.class.set_signature_options(
        psig,
        **opts,
      )
    end

    # Set a group of options.
    #
    # @param [Hash] opts set several options in one place
    # @option opts [String] :armored see {#armored=}
    # @option opts [String] :compression see {#compression=}
    # @option opts [String] :hash see {#hash=}
    # @option opts [String] :creation_time see {#creation_time=}
    # @option opts [String] :expiration_time see {#expiration_time=}
    def options=(opts)
      %i{armored compression hash creation_time expiration_time}.each do |prop|
        value = opts[prop]
        send("#{prop}=", value) unless value.nil?
      end
    end

    # Set whether the output will be ASCII-armored.
    #
    # @param armored [Boolean] true if the output should be
    #        ASCII-armored, false otherwise.
    def armored=(armored)
      Rnp.call_ffi(:rnp_op_sign_set_armor, @ptr, armored)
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
      Rnp.call_ffi(:rnp_op_sign_set_compression, @ptr, compression[:algorithm],
                   compression[:level])
    end

    # Set the hash algorithm used for the signatures.
    #
    # @param hash [String] the hash algorithm name
    def hash=(hash)
      Rnp.call_ffi(:rnp_op_sign_set_hash, @ptr, hash)
    end

    # Set the creation time for signatures.
    #
    # @param creation_time [Time, Integer] the creation time to use for all
    #   signatures. As an integer, this is the number of seconds since the
    #   unix epoch.
    def creation_time=(creation_time)
      creation_time = Rnp.uint32_seconds(creation_time, 'creation_time')
      Rnp.call_ffi(:rnp_op_sign_set_creation_time, @ptr, creation_time)
    end

    # Set the expiration time for signatures.
    #
    # @param expiration_time [Integer] the lifetime of the signature(s), as the
    #   number of seconds. The actual expiration date/time is the creation time
    #   plus this value. A value of 0 will create signatures that do not expire.
    def expiration_time=(expiration_time)
      expiration_time = Rnp.uint32_seconds(expiration_time, 'expiration_time')
      Rnp.call_ffi(:rnp_op_sign_set_expiration_time, @ptr, expiration_time)
    end

    # Set the input's file name. Makes sense only for an embedded
    # signature.
    #
    # @param file_name [String] the source data file name. The special
    #   value '_CONSOLE' may be used to mark the message as 'for your
    #   eyes only' (see RFC 4880 for the details).
    def file_name=(file_name)
      Rnp.call_ffi(:rnp_op_sign_set_file_name, @ptr, file_name)
    end

    # Set the input's file modification date. Makes sense only for an
    # embedded signature.
    #
    # @param file_mtime [Time, Integer] the modification date. As an
    #   integer, this is the number of seconds since the unix epoch.
    def file_mtime=(file_mtime)
      file_mtime = Rnp.uint32_seconds(file_mtime, 'file_mtime')
      Rnp.call_ffi(:rnp_op_sign_set_file_mtime, @ptr, file_mtime)
    end

    # Execute the operation.
    #
    # This should only be called once.
    #
    # @return [void]
    def execute
      Rnp.call_ffi(:rnp_op_sign_execute, @ptr)
    end

    # @api private
    def self.set_signature_options(psig, hash: nil, creation_time: nil,
                                   expiration_time: nil)
      Rnp.call_ffi(:rnp_op_sign_signature_set_hash, psig, hash) unless hash.nil?
      unless creation_time.nil?
        creation_time = Rnp.uint32_seconds(creation_time, 'creation_time')
        Rnp.call_ffi(:rnp_op_sign_signature_set_creation_time, psig,
                     creation_time)
      end
      unless expiration_time.nil?
        expiration_time = Rnp.uint32_seconds(expiration_time,
                                             'expiration_time')
        Rnp.call_ffi(:rnp_op_sign_signature_set_expiration_time, psig,
                     expiration_time)
      end
    end
  end # class
end # class

