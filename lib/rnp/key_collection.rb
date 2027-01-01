# frozen_string_literal: true

# (c) 2018-2026 Ribose Inc.

class Rnp
  # Enumerate each {Key} in the keyring.
  #
  # @return [self, Enumerator] an enumerator when no block is given
  def each_key(&block)
    block or return enum_for(:each_key)
    each_fingerprint do |fpr|
      key = find_key(fingerprint: fpr)
      yield key if key
    end
    self
  end

  # Get a list of all {Key} objects in the keyring.
  #
  # @return [Array<Key>]
  def keys
    each_key.to_a
  end
end
