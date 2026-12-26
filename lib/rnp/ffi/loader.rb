# frozen_string_literal: true

# (c) 2018-2020 Ribose Inc.

require 'ffi'

module LibRnp
  # Resolves the shared library the binding attaches to, in this order:
  #
  #   1. RNP_LIB_PATH, when set - an explicit override, used by the test
  #      suite to bind to an arbitrary librnp build
  #   2. the libraries vendored into a precompiled platform gem
  #   3. the system librnp
  module Loader
    # Directory the precompiled platform gems vendor their shared libraries
    # into (librnp plus the dependencies it needs). The pure-Ruby gem leaves
    # it holding nothing but this file.
    VENDOR_DIR = File.dirname(File.expand_path(__FILE__)).freeze

    # The names librnp is shipped under, most specific first: the Linux and
    # macOS sonames (librnp.so.0 / librnp.0.dylib), the Windows DLL (rnp.dll,
    # named librnp.dll by older builds) and the unversioned namelinks.
    VENDORED_NAMES = %w[librnp.so.0 librnp.so librnp.0.dylib librnp.dylib
                        rnp.dll librnp.dll].freeze

    # Historical system soname, then the plain name: a source-gem install
    # binds to a librnp provided by the system (see README.adoc).
    SYSTEM_NAMES = %w[rnp-0 rnp].freeze

    def self.candidates
      override = [ENV.fetch('RNP_LIB_PATH', nil)].compact
      vendored = VENDORED_NAMES.map { |name| File.join(VENDOR_DIR, name) }
                               .select { |path| File.file?(path) }
      override + vendored + SYSTEM_NAMES
    end

    # Windows resolves a DLL's dependencies through the DLL search path, not
    # through an rpath: put the vendored directory in front so a dependency
    # shipped beside librnp.dll is found there. (The released gems link
    # Botan/zlib/bzip2 statically, so this only matters for a locally built
    # DLL - see rakelib/vendor_librnp.rb.) A system librnp needs no change:
    # leave PATH untouched so the caller's entries (the DLL and its
    # dependencies on PATH) stay intact.
    def self.prepend_windows_path!
      return unless FFI::Platform::IS_WINDOWS
      return unless VENDORED_NAMES.any? { |name| File.file?(File.join(VENDOR_DIR, name)) }

      key = ENV.keys.find { |name| name.casecmp?('PATH') } || 'PATH'
      path = [VENDOR_DIR] + ENV.fetch(key, '').split(File::PATH_SEPARATOR)
      ENV[key] = path.uniq.join(File::PATH_SEPARATOR)
    end

    def self.load!
      prepend_windows_path!
      LibRnp.ffi_lib candidates
      # The library ffi_lib opened: the absolute path of a vendored library,
      # or the plain name a system librnp was found under (or the RNP_LIB_PATH
      # override). The first thing to look at when a load goes wrong.
      LibRnp.const_set(:LIBRNP_PATH, LibRnp.ffi_libraries.first&.name.to_s.freeze)
    end
  end
end
