# frozen_string_literal: true

# (c) 2026 Ribose Inc.

require 'ffi'

require 'rnp/error'
require 'rnp/ffi/librnp'
require 'rnp/utils'

class Rnp
  # Security rule levels, as accepted by {#add_security_rule}.
  SECURITY_RULE_LEVELS = {
    prohibited: LibRnp::RNP_SECURITY_PROHIBITED,
    insecure: LibRnp::RNP_SECURITY_INSECURE,
    default: LibRnp::RNP_SECURITY_DEFAULT
  }.freeze

  # Short rule-table type strings mapped to normalized feature type names.
  # The first three are the type strings accepted by {#add_security_rule};
  # the remaining kinds can appear in profile rules enumerated by
  # {#security_rule_at} but are not accepted for user-added rules.
  SECURITY_RULE_TYPES = {
    'hash' => 'hash algorithm',
    'symmetric' => 'symmetric algorithm',
    'public-key' => 'public key algorithm',
    'integrity' => 'integrity',
    's2k' => 's2k',
    'aead' => 'aead',
    'any' => 'any'
  }.freeze

  # Security rule usage symbols mapped to the corresponding action flag.
  SECURITY_RULE_USAGE = {
    key: LibRnp::RNP_SECURITY_VERIFY_KEY,
    verify_key: LibRnp::RNP_SECURITY_VERIFY_KEY,
    data: LibRnp::RNP_SECURITY_VERIFY_DATA,
    verify_data: LibRnp::RNP_SECURITY_VERIFY_DATA,
    sign_key: LibRnp::RNP_SECURITY_SIGN_KEY,
    sign_data: LibRnp::RNP_SECURITY_SIGN_DATA,
    encrypt: LibRnp::RNP_SECURITY_ENCRYPT,
    decrypt: LibRnp::RNP_SECURITY_DECRYPT,
    generate_key: LibRnp::RNP_SECURITY_GENERATE_KEY
  }.freeze

  # Add a security rule, overriding the default algorithm security
  # settings.
  #
  # @note Key signature validation status is cached, so rules should be
  #   changed before keyrings are loaded (or the keyring should be
  #   reloaded after updating rules).
  #
  # @param type [String] the feature type. Currently only
  #   'hash algorithm' is supported.
  # @param name [String] the feature name ('SHA1', 'MD5', etc). The same
  #   values are used as in {Rnp.supports?}.
  # @param level [Symbol, Integer] the security level: :prohibited (the
  #   feature is completely disabled), :insecure (valid signatures
  #   produced after `from` are marked as invalid) or :default (the
  #   feature is secure enough). The LibRnp::RNP_SECURITY_* level
  #   constants are also accepted.
  # @param from [Time, Integer] the timestamp from which the rule is
  #   active. Objects that have a creation time (like signatures) are
  #   matched with the closest rule from the past, unless there is a rule
  #   with the override flag.
  # @param override [Boolean] whether the rule overrides all other rules
  #   for the specified feature. May be used to temporarily enable or
  #   disable some feature value, reverting the change later via
  #   {#remove_security_rule}.
  # @param usage [Symbol, nil] limit the rule to one usage: :key/:verify_key
  #   (key signature verification), :data/:verify_data (data signature
  #   verification), :sign_key, :sign_data, :encrypt, :decrypt or
  #   :generate_key; nil applies it to all usages.
  # @return [void]
  def add_security_rule(type:, name:, level:, from: 0, override: false,
                        usage: nil)
    flags = 0
    flags |= LibRnp::RNP_SECURITY_OVERRIDE if override
    flags |= security_rule_usage(usage)
    Rnp.call_ffi(:rnp_add_security_rule, @ptr, type, name, flags,
                 security_rule_time(from), security_rule_level(level))
  end

  # Get the security rule applicable for the given feature value and
  # timestamp.
  #
  # @note If there is no matching rule, this falls back to the default
  #   security level with empty flags and `from`.
  #
  # @param type (see #add_security_rule)
  # @param name (see #add_security_rule)
  # @param time [Time, Integer] the timestamp for which the feature
  #   should be checked
  # @param usage (see #add_security_rule)
  # @return [Hash<Symbol, Integer>] a hash with :flags, :from and :level
  #   keys. :level is one of the LibRnp::RNP_SECURITY_* level constants
  #   (RNP_SECURITY_PROHIBITED, RNP_SECURITY_INSECURE,
  #   RNP_SECURITY_DEFAULT).
  def security_rule(type:, name:, time: 0, usage: nil)
    pflags = FFI::MemoryPointer.new(:uint32)
    pflags.write(:uint32, security_rule_usage(usage))
    pfrom = FFI::MemoryPointer.new(:uint64)
    plevel = FFI::MemoryPointer.new(:uint32)
    Rnp.call_ffi(:rnp_get_security_rule, @ptr, type, name,
                 security_rule_time(time), pflags, pfrom, plevel)
    {
      flags: pflags.read(:uint32),
      from: pfrom.read(:uint64),
      level: plevel.read(:uint32)
    }
  end

  # Remove security rule(s) matching the parameters.
  #
  # @note Use this with caution: this may also clear the default security
  #   rules, so all affected features would be considered of the default
  #   security level.
  #
  # @param type [String, nil] the feature type. If nil, all rules will be
  #   cleared.
  # @param name [String, nil] the feature name. If nil, all rules of the
  #   type will be cleared.
  # @param level (see #add_security_rule)
  # @param override [Boolean] match only rules with the override flag
  # @param usage (see #add_security_rule)
  # @param all [Boolean] remove all rules for the type and name
  # @param from [Time, Integer] the timestamp for which the rule should
  #   be removed. Ignored when `all` is true.
  # @return [Integer] the number of removed rules
  def remove_security_rule(type:, name:, level: :default, override: false,
                           usage: nil, all: false, from: 0)
    flags = 0
    flags |= LibRnp::RNP_SECURITY_OVERRIDE if override
    flags |= security_rule_usage(usage)
    flags |= LibRnp::RNP_SECURITY_REMOVE_ALL if all
    premoved = FFI::MemoryPointer.new(:size_t)
    Rnp.call_ffi(:rnp_remove_security_rule, @ptr, type, name,
                 security_rule_level(level), flags,
                 security_rule_time(from), premoved)
    premoved.read(:size_t)
  end

  # Number of rules in the security profile, including default and
  # user-added rules.
  #
  # @return [Integer]
  def security_rule_count
    pcount = FFI::MemoryPointer.new(:size_t)
    Rnp.call_ffi(:rnp_get_security_rule_count, @ptr, pcount)
    pcount.read(:size_t)
  end

  # Get a security rule by its index in the profile's rule table. Use with
  # {#security_rule_count} to enumerate all rules.
  #
  # @param index [Integer] the 0-based rule index
  # @return [Hash<Symbol, Object>] a hash with :type (the feature type
  #   string accepted by {#add_security_rule}, or a profile rule kind such
  #   as 'integrity', 's2k' or 'aead'), :name, :flags, :from and :level keys
  def security_rule_at(index)
    ptype = FFI::MemoryPointer.new(:pointer)
    pname = FFI::MemoryPointer.new(:pointer)
    pflags = FFI::MemoryPointer.new(:uint32)
    pfrom = FFI::MemoryPointer.new(:uint64)
    plevel = FFI::MemoryPointer.new(:uint32)
    Rnp.call_ffi(:rnp_get_security_rule_at, @ptr, index, ptype, pname,
                 plevel, pfrom, pflags)
    rule_hash(ptype, pname, pflags, pfrom, plevel)
  ensure
    free_rule_buffer(ptype)
    free_rule_buffer(pname)
  end

  # Enumerate every rule in the security profile (default rules included).
  #
  # @return [Array<Hash>] see {#security_rule_at}
  def security_rules
    (0...security_rule_count).map { |index| security_rule_at(index) }
  end

  # Whether librnp was built with FIPS-compliant defaults
  # (ENABLE_FIPS_MODE=On). Reflects the compile-time build switch only, not
  # runtime changes to the security profile.
  #
  # @return [Boolean]
  def fips_mode_enabled?
    penabled = FFI::MemoryPointer.new(:size_t)
    Rnp.call_ffi(:rnp_is_fips_mode_enabled, @ptr, penabled)
    penabled.read(:size_t) != 0
  end

  # Set the timestamp used in all operations instead of the system time.
  # This includes key/signature generation (used as the creation date)
  # and verification of keys and signatures (used as the current time).
  #
  # @param time [Time, Integer] the timestamp to use. A value of 0
  #   restores the original behavior (the system time is used).
  # @return [void]
  def timestamp=(time)
    Rnp.call_ffi(:rnp_set_timestamp, @ptr, security_rule_time(time))
  end

  private

  def rule_hash(ptype, pname, pflags, pfrom, plevel)
    type_ptr = ptype.read_pointer
    name_ptr = pname.read_pointer
    rule_type = type_ptr.null? ? nil : type_ptr.read_string
    {
      type: SECURITY_RULE_TYPES.fetch(rule_type, rule_type),
      name: name_ptr.null? ? nil : name_ptr.read_string,
      flags: pflags.read(:uint32),
      from: pfrom.read(:uint64),
      level: plevel.read(:uint32)
    }
  end

  def free_rule_buffer(pointer)
    buffer = pointer&.read_pointer
    LibRnp.rnp_buffer_destroy(buffer) if buffer && !buffer.null?
  end

  def security_rule_level(level)
    return level if level.is_a?(Integer)
    SECURITY_RULE_LEVELS.fetch(level) do
      raise ArgumentError, "invalid security rule level: #{level.inspect}"
    end
  end

  def security_rule_usage(usage)
    return 0 if usage.nil?

    SECURITY_RULE_USAGE.fetch(usage) do
      raise ArgumentError, "invalid security rule usage: #{usage.inspect}"
    end
  end

  def security_rule_time(time)
    time.is_a?(::Time) ? time.to_i : time
  end
end
