# frozen_string_literal: true

# Installs a built gem into a throwaway GEM_HOME and runs the spec suite
# against what got installed - not against this checkout. This is the proof
# behind "a platform gem works with no system librnp": the suite runs from a
# copy of spec/ with nothing on $LOAD_PATH except the installed gem, and
# first the script shows that no system librnp is even reachable.
#
#   ruby rakelib/gem_smoke.rb pkg/rnp-1.2.1-arm64-darwin.gem
#   rake audit:install          # every gem in pkg/
#
# The source (ruby platform) gem is reported rather than exercised: it binds
# to whatever librnp the system provides, which is exactly what it promises,
# and the test matrix covers it against three librnp versions.
require 'English'
require 'fileutils'
require 'rbconfig'
require 'rubygems/package'
require 'shellwords'
require 'tmpdir'

# Nothing a build machine left behind may steer the search: an RNP_LIB_PATH
# or a loader path from the environment would let the suite pass on a
# library the gem does not ship. A nil value UNSETS the variable in the
# child environment, which is the whole point - do not compact it away.
def sanitized_env(gem_home, gem_path)
  {
    'GEM_HOME' => gem_home,
    'GEM_PATH' => gem_path,
    'RNP_LIB_PATH' => nil,
    'LD_LIBRARY_PATH' => nil,
    'DYLD_LIBRARY_PATH' => nil,
    'DYLD_FALLBACK_LIBRARY_PATH' => nil,
    'BUNDLE_GEMFILE' => nil,
    'BUNDLE_BIN_PATH' => nil,
    'RUBYOPT' => nil,
    'RUBYLIB' => nil,
    'RUBYGEMS_GEMDEPS' => nil
  }
end

def ruby_capture(env, *args, chdir: nil)
  IO.popen(env, [RbConfig.ruby, *args], err: File::NULL, chdir: chdir, &:read)
end

def ruby_exec(env, *args, chdir: nil)
  puts "+ ruby #{args.join(' ')}"
  system(env, RbConfig.ruby, *args, **{ chdir: chdir }.compact)
end

# Stream a child ruby to our stdout while keeping what it printed, so a run
# that discovered nothing at all can be told apart from a run that passed.
def ruby_stream(env, *args, chdir: nil)
  puts "+ ruby #{args.join(' ')}"
  out = +''
  IO.popen(env, [RbConfig.ruby, *args], err: %i[child out], chdir: chdir) do |io|
    io.each_line do |line|
      out << line
      print line
    end
  end
  [out, $CHILD_STATUS.success?]
end

# rspec's launcher, resolved from the gem itself rather than through a
# binstub: under `bundle exec` a bin stub belongs to the bundle, and the
# suite here has to run OUTSIDE it (the installed gem, not the checkout).
def rspec_launcher
  core = Gem::Specification.find_by_name('rspec-core')
  exe = File.join(core.full_gem_path, 'exe', 'rspec')
  return exe if File.file?(exe)

  Gem.bin_path('rspec', 'rspec')
end

# dlopen by the plain names a system librnp answers to. A platform gem has
# to be able to say "no system librnp is reachable here", otherwise this
# smoke proves nothing about self-containment.
SYSTEM_LIBRNP_PROBE = <<~RUBY
  require "ffi"
  module Probe
    extend FFI::Library
  end
  begin
    Probe.ffi_lib(%w[rnp-0 rnp])
    puts "reachable"
  rescue LoadError
    puts "absent"
  end
RUBY

# librnp's version as the pin names it (the "v" tag prefix is not part of
# the version string librnp reports). A pin that is a branch or a SHA has
# no comparable version.
def expected_librnp_version
  lines = File.readlines(File.expand_path('../NATIVE_PINS', __dir__)).map(&:strip)
  pin = lines.reject { |l| l.empty? || l.start_with?('#') }
             .to_h { |line| line.split('=', 2) }['librnp']
  pin.to_s.start_with?('v') ? pin[1..] : nil
end

gem_path = ARGV[0] or abort 'usage: ruby rakelib/gem_smoke.rb <gem>'
abort "#{gem_path} not found" unless File.file?(gem_path)

spec = Gem::Package.new(gem_path).spec
platform = spec.platform.to_s
puts "== #{File.basename(gem_path)} (platform #{platform})"

if platform == 'ruby'
  puts '   source gem: binds to a system librnp, nothing to prove here'
  exit 0
end

# The runtime gems (ffi, rspec-core) may live in Bundler's vendor/bundle rather
# than in the default Gem.path, so carry every gem root this process loaded
# into the smoke environment as well.
def gem_roots_from_bundler
  roots = Gem.loaded_specs.values.map { |spec| File.dirname(File.dirname(spec.full_gem_path)) }
  if defined?(Bundler) && Bundler.respond_to?(:bundle_path)
    base = Bundler.bundle_path.to_s
    roots << base
    roots << File.join(base, 'ruby', RbConfig::CONFIG['ruby_version'])
  end
  roots.concat(Dir.glob(File.expand_path('../vendor/bundle/ruby/*', __dir__)))
  roots
end

gem_paths = [ENV.fetch('GEM_PATH', nil), Gem.path.join(File::PATH_SEPARATOR), *gem_roots_from_bundler]
original_gem_path =
  gem_paths.compact.reject(&:empty?).uniq.join(File::PATH_SEPARATOR)
rspec_bin = rspec_launcher

# Install the gem into a throwaway GEM_HOME and return the environment the
# suite has to run in.
def install_gem(gem_path, original_gem_path, tmp)
  gem_home = File.join(tmp, 'gems')
  FileUtils.mkdir_p(gem_home)
  # macOS's per-user temp dir is a symlink (/var -> /private/var): the
  # paths RubyGems reports are resolved, so compare resolved paths.
  gem_home = File.realpath(gem_home)
  env = sanitized_env(gem_home,
                      [gem_home, original_gem_path].join(File::PATH_SEPARATOR))
  installed = ruby_exec(env, '-S', 'gem', 'install', '--local',
                        '--install-dir', gem_home, '--ignore-dependencies',
                        File.expand_path(gem_path), '--no-document')
  abort 'install failed' unless installed

  [env, gem_home]
end

# The self-containment proof: no system librnp is reachable, and the library
# dlopen actually opened - reported by ffi_libraries - is the gem's own.
def prove_self_contained(env, gem_home, tmp)
  # Run outside the checkout: a Windows Ruby can otherwise resolve the
  # checkout's lib/rnp before the installed gem.
  reachable = ruby_capture(env, '-e', SYSTEM_LIBRNP_PROBE, chdir: tmp).to_s.include?('reachable')
  if !reachable
    puts '   no system librnp is reachable - the gem is on its own'
  elsif ENV['RNP_SMOKE_ALLOW_SYSTEM_LIB'] == '1'
    puts '   note: a system librnp is also reachable here'
  else
    abort 'a system librnp is reachable on this machine, so this smoke ' \
          'cannot prove the gem is self-contained - remove it, or set ' \
          'RNP_SMOKE_ALLOW_SYSTEM_LIB=1 to accept a weaker proof'
  end
  gem_dir, library, version = locate_loaded_gem(env, tmp)
  puts "   gem:     #{gem_dir}"
  puts "   library: #{library}"
  puts "   librnp:  #{version}"
  unless gem_dir.to_s.start_with?(gem_home) && library.to_s.start_with?(gem_home)
    abort 'the suite would not run against the installed gem'
  end
  expected = expected_librnp_version
  return if expected.nil? || version == expected

  abort "the gem runs librnp #{version}, but the pin says #{expected}"
end

# Which files did RubyGems and dlopen actually open? Anything but the
# installed gem (this checkout, a bundler stub, a system librnp) voids it.
def locate_loaded_gem(env, tmp)
  report = 'require "rnp"; puts Gem.loaded_specs["rnp"].full_gem_path; ' \
           'puts LibRnp.ffi_libraries.first.name; puts Rnp.version_string_full'
  ruby_capture(env, '-e', report, chdir: tmp).to_s.lines.map(&:strip)
end

# spec/ is copied out of the checkout so spec_helper's $LOAD_PATH entry
# points at nothing: only the installed gem can satisfy `require "rnp"`.
# rspec runs from the suite root so its default spec/ discovery applies,
# and an empty discovery is treated as a failure, not a pass.
def run_installed_suite(env, rspec_bin, tmp)
  suite = File.join(tmp, 'spec')
  FileUtils.mkdir_p(suite)
  FileUtils.cp_r(File.expand_path('../spec', __dir__), File.join(suite, 'spec'))
  FileUtils.rm_rf(File.join(suite, 'spec', 'reports'))
  output, passed = ruby_stream(env, rspec_bin, '--format', 'progress', chdir: suite)
  abort 'the installed gem failed the suite' unless passed
  abort 'the suite discovered no examples' if output.match?(/^0 examples/)
end

Dir.mktmpdir('rnp-gem-smoke') do |tmp|
  env, gem_home = install_gem(gem_path, original_gem_path, tmp)
  prove_self_contained(env, gem_home, tmp)
  run_installed_suite(env, rspec_bin, tmp)
  puts "== #{File.basename(gem_path)} passed the suite from a clean GEM_HOME"
end
