# frozen_string_literal: true

require 'English'
require 'rubygems/package'
require 'shellwords'

# Shipped-artifact audits for the precompiled platform gems, run by
# `rake audit:all` (rakelib/platform.rake) between vendoring and packaging:
#
#   symbols   every FFI attachment resolves against the vendored librnp
#   linkage   the vendored libraries are relocatable and self-contained
#   doctrine  the built gems carry what their platform promises, and
#             platform gems never compile at install
#
# Nothing here ships in a gem: it is packaging tooling for the release
# workflow (.github/workflows/test-and-release.yml).
module Audits
  # librnp's own library, as vendored by rakelib/vendor_librnp.rb
  LIBRNP_PATTERN = %r{\Alib/rnp/ffi/(librnp\.(so(\.0)?|0\.dylib|dylib)|rnp\.dll|librnp\.dll)\z}.freeze

  # Files a platform gem must carry: the binding's library, its manifest.
  REQUIRED_PLATFORM_FILES = %w[lib/rnp/ffi/VENDOR.txt].freeze

  # Anything that is neither a build product of vendor_librnp.rb nor part
  # of the platform runtime makes a platform gem depend on the user's
  # system, so it is reported instead of being silently shipped.
  def self.vendored_libraries(dir = 'lib/rnp/ffi')
    Dir.glob(File.join(dir, '*')).select { |path| binary_library?(path) }.sort
  end

  def self.binary_library?(path)
    File.file?(path) && path.match?(/\.(so(\..*)?|dylib|dll)\z/)
  end

  def self.librnp_library(dir = 'lib/rnp/ffi')
    vendored_libraries(dir).find { |path| File.basename(path).start_with?('librnp') }
  end

  # ---- symbols -----------------------------------------------------------

  # Both attachment styles in lib/rnp/ffi (librnp.rb and the optional table
  # in optional.rb): the optional hash (soft-attached, absent symbols raise
  # Rnp::FeatureNotAvailableError) and the direct attach_function calls
  # (hard-attached, absent symbols make the whole gem fail to load).
  def self.attached_symbols
    sources = Dir.glob('lib/rnp/ffi/*.rb').sort.map { |path| File.read(path) }
    gated = sources.flat_map do |source|
      source.scan(/^\s+(rnp_[a-z_0-9]+):\s*\[/).flatten
    end
    direct = sources.flat_map do |source|
      source.scan(/attach_function :(rnp_[a-z_0-9]+)/).flatten
    end
    (gated + direct).uniq.sort
  end

  # Plain -g, not -U: GNU binutils nm (Debian bookworm 2.40) accepts -U but
  # then ignores the file operand entirely. Undefined externals print two
  # columns, so split[2] is nil for them and the compact drops them.
  def self.exported_symbols(library)
    `nm -g #{Shellwords.escape(library)}`
      .lines.map { |line| line.split[2] }.compact
      .map { |name| name.sub(/\A_/, '') }
      .select { |name| name.start_with?('rnp_') }.uniq.sort
  end

  # A stale attachment is a LoadError (or a FeatureNotAvailableError where
  # the Ruby API expects the function) on every user's machine, so it is
  # fatal. The reverse direction is not: librnp's C surface is wider than
  # the binding by design (the binding attaches what the Ruby API uses), so
  # unattached exports are reported as drift for the binding to catch up.
  def self.symbol_drift(library)
    exported = exported_symbols(library)
    {
      attached_but_not_exported: attached_symbols - exported,
      exported_but_not_attached: exported - attached_symbols
    }
  end

  # ---- linkage -----------------------------------------------------------

  def self.darwin?
    RbConfig::CONFIG['host_os'].match?(/darwin/)
  end

  def self.windows?
    RbConfig::CONFIG['host_os'].match?(/mswin|mingw|cygwin/i)
  end

  # Every dynamic dependency of one vendored library: install names on
  # Mach-O, NEEDED entries on ELF.
  def self.dependencies(library)
    if darwin?
      `otool -L #{Shellwords.escape(library)}`.lines.drop(1)
                                              .map { |line| line.strip.split.first }
    else
      `readelf -d #{Shellwords.escape(library)}`.scan(/NEEDED \[(.+)\]/).flatten
    end
  end

  def self.run_paths(library)
    if darwin?
      `otool -l #{Shellwords.escape(library)}`.scan(/cmd LC_RPATH\n\s+ path (\S+)/)
                                              .flatten
    else
      `readelf -d #{Shellwords.escape(library)}`
        .scan(/(?:RUNPATH|RPATH) \[(.+)\]/).flatten.flat_map { |p| p.split(':') }
    end
  end

  # A library may depend on a sibling it ships with (relative name, resolved
  # through its own run path) or on the platform runtime - never on an
  # absolute path, which is how a build machine leaks into a gem.
  def self.linkage_problems(library, vendored)
    name = File.basename(library)
    siblings = vendored.map { |p| File.basename(p) }
    problems = dependencies(library).flat_map do |dep|
      next [] if dep.match?(%r{\A(@rpath/)?#{Regexp.escape(name)}\z})
      next [] if runtime_library?(dep)
      next [] if siblings.include?(dep.sub(%r{\A@rpath/}, ''))

      ["#{name}: depends on #{dep}, which is neither vendored nor part of the runtime"]
    end
    problems + run_path_problems(library)
  end

  def self.run_path_problems(library)
    name = File.basename(library)
    run_paths(library).flat_map do |path|
      next [] if path.start_with?('$ORIGIN', '@loader_path', '@executable_path', '@rpath')

      ["#{name}: non-relocatable run path #{path}"]
    end
  end

  # The runtime each platform guarantees; mirrors LibrnpVendorer::RUNTIME_LIBS
  # (kept separate so the audit does not inherit the build's own blind spots).
  RUNTIME_PATTERNS = {
    'darwin' => [%r{\A/(usr/lib|System/Library/Frameworks)/}],
    'linux' => [/\Alibc\.so\.6\z/, /\Alibm\.so\.6\z/, /\Alibpthread\.so\.0\z/,
                /\Alibdl\.so\.2\z/, /\Alibrt\.so\.1\z/, /\Alibc\.musl-/,
                /\Ald-linux-/, /\Alibgcc_s\.so\.1\z/]
  }.freeze

  def self.runtime_library?(name)
    patterns = RUNTIME_PATTERNS.fetch(darwin? ? 'darwin' : 'linux')
    patterns.any? { |pattern| name.match?(pattern) }
  end

  # Build trees leave their absolute paths behind in rpaths, install names
  # and -g records; a gem must not point at the machine that built it.
  def self.build_path_leaks(library, roots)
    strings = `strings #{Shellwords.escape(library)}`.lines
    roots.flat_map do |root|
      next [] if root.to_s.empty?

      root = root.to_s.chomp('/')
      # A path boundary, not a substring: a short workspace root such as
      # /work otherwise matches every source path containing "/work" (for
      # example src/lib/pubkey/workfactor.cpp).
      pattern = %r{(?<![\w.-])#{Regexp.escape(root)}(?:/|[\s"'`:]|\z)}
      found = strings.count { |line| line.match?(pattern) }
      found.positive? ? ["#{File.basename(library)}: embeds the build path #{root}"] : []
    end
  end

  # ---- packaging doctrine ----------------------------------------------

  def self.doctrine_problems(gem_path)
    spec = Gem::Package.new(gem_path).spec
    files = spec.files.map { |f| f.gsub('\\', '/') }
    platform = spec.platform.to_s
    problems = []
    problems << 'ships extensions (a released gem never compiles at install)' unless spec.extensions.empty?
    problems << 'is missing the Ruby binding sources' unless files.include?('lib/rnp.rb')
    problems += platform == 'ruby' ? source_gem_problems(files) : platform_gem_problems(files)
    problems
  end

  # The ruby (source) gem binds to a system librnp; it must not carry
  # binaries that would only ever work on the platform that built them.
  def self.source_gem_problems(files)
    binaries = files.grep(%r{\Alib/rnp/ffi/.*\.(so|dylib|dll)\z})
    binaries.map { |f| "source gem ships a platform binary (#{f})" }
  end

  def self.platform_gem_problems(files)
    problems = []
    problems << 'carries no vendored librnp' unless files.any? { |f| f.match?(LIBRNP_PATTERN) }
    REQUIRED_PLATFORM_FILES.each do |required|
      problems << "is missing #{required}" unless files.include?(required)
    end
    absolute = files.select { |f| f.start_with?('/') }
    absolute.each { |f| problems << "carries an absolute path (#{f})" }
    problems
  end
end
