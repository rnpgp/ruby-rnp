# frozen_string_literal: true

lib = File.expand_path('../lib', __FILE__)
$LOAD_PATH.unshift(lib) unless $LOAD_PATH.include?(lib)
require 'rnp/version'

Gem::Specification.new do |spec|
  spec.name          = 'rnp'
  spec.version       = Rnp::VERSION
  spec.authors       = ['Ribose Inc.']
  spec.email         = ['open.source@ribose.com']

  spec.summary       = 'Ruby bindings for the rnp OpenPGP library'
  spec.description   = <<~DESC
    Support rnp's OpenPGP functionality via ruby-ffi.

    The precompiled platform gems vendor librnp together with the Botan
    crypto backend and every other shared library it needs, so nothing has
    to be installed beside them. The platform-independent (ruby) gem carries
    the binding only and uses a librnp provided by the system.
  DESC
  spec.homepage      = 'https://www.ribose.com'
  spec.license       = 'MIT'

  spec.files         = `git ls-files -z`.split("\x0").grep(%r{^(lib)/})
  spec.extra_rdoc_files = %w[README.adoc CHANGELOG.adoc LICENSE.txt]
  spec.require_paths = ['lib']

  spec.required_ruby_version = '>= 2.7.0'

  spec.metadata['yard.run'] = 'yard'
  spec.metadata['source_code_uri'] = 'https://github.com/rnpgp/ruby-rnp'
  spec.metadata['changelog_uri'] =
    'https://github.com/rnpgp/ruby-rnp/blob/main/CHANGELOG.adoc'

  spec.add_development_dependency 'asciidoctor', '~> 2.0'
  spec.add_development_dependency 'bundler', '>= 2'
  spec.add_development_dependency 'rake', '~> 13.0'
  spec.add_development_dependency 'redcarpet', '~> 3.6'
  spec.add_development_dependency 'rspec', '~> 3.13'
  spec.add_development_dependency 'rubocop', '~> 1.28'
  spec.add_development_dependency 'simplecov', '~> 0.22'
  spec.add_development_dependency 'simplecov-json', '~> 0.2'
  spec.add_development_dependency 'yard', '~> 0.9'

  # 1.16 is the first release that ships precompiled binaries for the
  # mingw-ucrt Ruby platform and for arm64/aarch64, which is what lets the
  # platform gems install without a compiler; verified against Ruby 4.1 with
  # 1.17.4 (FFI's binaries are per platform, not per Ruby minor).
  spec.add_runtime_dependency 'ffi', '~> 1.16'
end
