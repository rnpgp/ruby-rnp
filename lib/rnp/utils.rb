# frozen_string_literal: true

# (c) 2018 Ribose Inc.

require 'ffi'

require 'rnp/error'
require 'rnp/ffi/librnp'

class Rnp
  # @api private
  #
  # Calls the LibRnp FFI function indicated.
  # If the return code is <0, an error will be raised.
  #
  # @param fn [Symbol] the name of the function to call
  # @param args the arguments to pass to the FFI function
  # @return [void]
  def self.call_ffi(fn, *args)
    rc = LibRnp.method(fn).call(*args)
    Rnp.raise_error("#{fn} failed", rc) unless rc.zero?
    nil
  end

  # Convert a Time, Date, DateTime, or Integer to seconds since the Unix
  # epoch. Date and DateTime are supported when the date library is loaded.
  #
  # @api private
  def self.time_seconds(value, name = 'time')
    return value if value.is_a?(Integer)
    return value.to_i if value.is_a?(Time)
    if defined?(::Date) && value.is_a?(::Date)
      return value.to_time.to_i
    end

    raise TypeError,
          "#{name} must be an Integer, Time, Date, or DateTime"
  end

  # Convert and validate a value passed to an unsigned 32-bit seconds
  # parameter (expiration times, lifetimes, creation times).
  #
  # @api private
  def self.uint32_seconds(value, name = 'expiration_time')
    value = time_seconds(value, name)
    unless value.between?(0, 0xffffffff)
      raise RangeError,
            "#{name} #{value} is outside the supported range " \
            "0..4294967295 seconds"
    end
    value
  end

  # @api private
  def self.inspect_ptr(myself)
    ptr_format = "0x%0#{FFI::Pointer.size * 2}x"
    ptr_s = format(ptr_format, myself.instance_variable_get(:@ptr).address)
    class_name = myself.class.to_s
    "#<#{class_name}:#{ptr_s}>"
  end

  unless FFI::MemoryPointer.respond_to?(:from_data)
    # @api private
    class << FFI::MemoryPointer
      def from_data(data)
        buf = FFI::MemoryPointer.new(:uint8, data.bytesize)
        buf.write_bytes(data)
        buf
      end
    end
  end
end # class

