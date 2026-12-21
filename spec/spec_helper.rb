# frozen_string_literal: true

# (c) 2018 Ribose Inc.

if ENV["COVERAGE"] == "true"
  require "simplecov"
  require "simplecov-json"

  SimpleCov.start do
    formatter SimpleCov::Formatter::MultiFormatter.new(
      [
        SimpleCov::Formatter::HTMLFormatter,
        SimpleCov::Formatter::JSONFormatter
      ]
    )
  end
end

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
require "rnp"

# Configures an Rnp context for the legacy test keyrings. Newer librnp
# default profiles deprecate RSA and ElGamal encryption, so override those
# rules when the security-rule API is available.
module LegacySecurityProfile
  def new_rnp
    rnp = Rnp.new
    return rnp unless LibRnp::HAVE_RNP_GET_SECURITY_RULE_COUNT

    %w[RSA ELGAMAL].each do |algo|
      rnp.add_security_rule(type: 'public key algorithm', name: algo,
                            level: :default, override: true)
    end
    rnp
  end
end

RSpec.configure do |config|
  config.include LegacySecurityProfile
end
