# frozen_string_literal: true

require "fileutils"
require "rubygems/package"
require "rbconfig"

require "rake/clean"

require_relative "audits"
require_relative "vendor_librnp"

# The platform set the release workflow builds, modelled on leptris-ruby:
# every entry has a `gem:native:<platform>` task here and a build leg in
# .github/workflows/test-and-release.yml. `any` is the pure-Ruby source gem.
PLATFORMS = %w[
  x86_64-linux
  aarch64-linux
  x86_64-linux-musl
  aarch64-linux-musl
  x86_64-darwin
  arm64-darwin
  x64-mingw-ucrt
  aarch64-mingw-ucrt
].freeze

# Build roots whose absolute paths must not survive into a shipped binary
# (the build checkout, the vendoring script's build tree and the prefixes
# under it).
def build_path_roots
  workspace = File.expand_path("..", __dir__)
  [workspace, File.join(workspace, "tmp", "native"), ENV.fetch("RNP_BUILD_ROOT", nil)].compact.uniq
end

# ---- vendoring ----------------------------------------------------------

desc "Build librnp + Botan and vendor the shared libraries into lib/rnp/ffi"
task "vendor:librnp" do
  ruby File.join(__dir__, "vendor_librnp.rb")
end

# ---- gem packaging -----------------------------------------------------

# Each platform task packages in its own right (no Gem::PackageTask): the
# bundler-generated `gem` task would otherwise build the source gem in the
# same invocation, and a release leg must produce exactly one artifact.
def package_gem(spec)
  FileUtils.mkdir_p("pkg")
  built = Gem::Package.build(spec)
  FileUtils.mv(built, File.join("pkg", File.basename(built)))
  File.join("pkg", File.basename(built))
end

def vendored_files
  manifest = "lib/rnp/ffi/VENDOR.txt"
  abort "platform gem: #{manifest} is missing - it is written by rake vendor:librnp" \
    unless File.file?(manifest)

  Audits.vendored_libraries + [manifest]
end

desc "Define and build the pure-Ruby (source) gem"
task "platform:any" do
  spec = Gem::Specification.load("rnp.gemspec").dup
  puts "built #{package_gem(spec)}"
end

PLATFORMS.each do |platform|
  desc "Package the vendored libraries as a #{platform} gem (run vendor:librnp first)"
  task "platform:#{platform}" do
    files = vendored_files
    abort "platform:#{platform}: nothing vendored in lib/rnp/ffi - run rake vendor:librnp" if files.empty?

    spec = Gem::Specification.load("rnp.gemspec").dup
    spec.platform = Gem::Platform.new(platform)
    spec.files += files
    # A platform gem never rebuilds: the libraries are already in it.
    spec.extensions = []
    puts "built #{package_gem(spec)}"
  end

  desc "Vendor, audit and build the #{platform} gem"
  task "gem:native:#{platform}" do
    sh "rake vendor:librnp audit:linkage audit:symbols platform:#{platform}"
  end
end

desc "Build the pure-Ruby (source) gem"
task "gem:native:any" => "platform:any"

# ---- audits ------------------------------------------------------------

namespace :audit do
  desc "Fail when an FFI attachment has no symbol in the vendored librnp"
  task :symbols do
    # nm cannot read MSVC PE export tables, and the runner shells have no
    # nm on PATH anyway; the darwin and linux legs enforce the mirror, and
    # audit:install proves a Windows gem loads.
    if Audits.windows?
      puts "audit:symbols: skipped on Windows (PE export tables)"
      next
    end
    library = Audits.librnp_library
    abort "audit:symbols: vendored librnp not found - run rake vendor:librnp" unless library

    drift = Audits.symbol_drift(library)
    stale = drift[:attached_but_not_exported]
    unless stale.empty?
      puts "attached but NOT exported (every one of these fails at load time):"
      stale.each { |name| puts "  #{name}" }
      abort "audit:symbols: stale attachments"
    end
    exported = Audits.exported_symbols(library)
    unattached = drift[:exported_but_not_attached]
    puts "audit:symbols: #{Audits.attached_symbols.length} attachments resolve " \
         "against #{File.basename(library)} (#{exported.length} exported rnp_* symbols)"
    unless unattached.empty?
      # Informational: the binding attaches the surface the Ruby API uses,
      # so a librnp release can widen the C surface without breaking it.
      puts "audit:symbols: #{unattached.length} exported symbols have no attachment yet:"
      unattached.each { |name| puts "  #{name}" }
    end
  end

  desc "Fail on non-relocatable or non-self-contained vendored libraries"
  task :linkage do
    vendored = Audits.vendored_libraries
    abort "audit:linkage: nothing vendored in lib/rnp/ffi - run rake vendor:librnp" if vendored.empty?

    # PE import tables need dumpbin, which no runner shell has on PATH; the
    # install smoke (rakelib/gem_smoke.rb) proves a Windows gem instead.
    if Audits.windows?
      puts "audit:linkage: skipped on Windows (PE import tables); " \
           "audit:install proves the gem"
      next
    end
    problems = vendored.flat_map do |library|
      Audits.linkage_problems(library, vendored) +
        Audits.build_path_leaks(library, build_path_roots)
    end
    problems.each { |problem| puts "  #{problem}" }
    abort "audit:linkage: #{problems.length} problem(s)" unless problems.empty?

    puts "audit:linkage: #{vendored.length} vendored libraries relocatable and " \
         "self-contained (#{vendored.map { |l| File.basename(l) }.join(', ')})"
  end

  desc "Audit pkg/*.gem for the packaging doctrine"
  task :doctrine do
    gems = Dir.glob("pkg/*.gem")
    abort "audit:doctrine: no gems in pkg/ - build first (rake gem:native:<platform>)" if gems.empty?

    gems.each do |gem|
      problems = Audits.doctrine_problems(gem)
      if problems.empty?
        spec = Gem::Package.new(gem).spec
        puts "audit:doctrine: #{File.basename(gem)} OK " \
             "(#{spec.platform}, #{spec.files.length} files)"
      else
        abort "audit:doctrine: #{File.basename(gem)}: #{problems.join(', ')}"
      end
    end
  end

  desc "Install every built gem in a clean GEM_HOME and run the suite on it"
  task :install do
    gems = Dir.glob("pkg/*.gem")
    abort "audit:install: no gems in pkg/ - build first (rake gem:native:<platform>)" if gems.empty?

    gems.each { |gem| ruby File.join(__dir__, "gem_smoke.rb"), gem }
  end

  desc "Run every shipped-artifact audit"
  task all: %i[linkage symbols doctrine install]
end

CLOBBER.include("pkg")
# The vendored libraries are build products; the Ruby sources that live
# beside them are not, so the patterns stay explicit about extensions.
CLEAN.include("lib/rnp/ffi/VENDOR.txt",
              "lib/rnp/ffi/*.so", "lib/rnp/ffi/*.so.*",
              "lib/rnp/ffi/*.dylib", "lib/rnp/ffi/*.dll")
