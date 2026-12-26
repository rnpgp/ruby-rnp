# frozen_string_literal: true

require 'etc'
require 'English'
require 'fileutils'
require 'shellwords'
require 'tmpdir'

# Builds librnp and every shared library it needs from source and vendors
# them into lib/rnp/ffi/ for the precompiled platform gems
# (.github/workflows/test-and-release.yml, rakelib/platform.rake).
#
# Stdlib only - no bundler, no gems: the release workflow runs this file
# directly inside the build containers, which carry a bare ruby.
#
#   ruby rakelib/vendor_librnp.rb                     # host build
#   rake vendor:librnp                               # same thing
#   RNP_CMAKE_EXTRA="-DFOO=bar" ruby rakelib/vendor_librnp.rb
#
# What lands in lib/rnp/ffi/ (the FFI loader's vendor directory):
#
#   librnp.so.0 | librnp.0.dylib | rnp.dll     the binding's own library
#   libbotan-3.so.14 | libbotan-3.14.dylib     the crypto backend
#   libz.so.1, libbz2.so.1.0 (Linux only)      not guaranteed by the base OS
#   VENDOR.txt                                 pins, licences, rebuild notes
#
# Everything ships relocatable: ELF objects carry RUNPATH=$ORIGIN, Mach-O
# objects carry LC_RPATH=@loader_path with @rpath install names, and the
# Windows gem needs no search-path help at all because Botan, zlib and
# bzip2 are linked statically into rnp.dll. rake audit:linkage (in
# rakelib/platform.rake) re-proves all of this before anything is packaged.
#
# G10 (the GnuPG-compatible s-expression key store) stays enabled: rnp
# builds its libsexpp submodule as a static library folded into librnp, so
# it adds no runtime dependency and no extra vendored file.
class LibrnpVendorer
  # NATIVE_PINS is the single source of truth for both pins; the workflows
  # read the same file, so no copy of a version may appear anywhere else.
  def self.pins
    @pins ||= File.readlines(File.expand_path('../NATIVE_PINS', __dir__))
                  .map(&:strip)
                  .reject { |line| line.empty? || line.start_with?('#') }
                  .to_h { |line| line.split('=', 2) }
  end

  def self.pin(name)
    pins.fetch(name)
  end

  # Libraries the platform runtime itself provides. They are the only
  # dependencies a vendored librnp may keep, and each is matched by
  # registered name below - anything else fails the build, because that
  # would make a platform gem depend on the user's system.
  RUNTIME_LIBS = {
    'linux' => [/\Alibc\.so\.6\z/, /\Alibm\.so\.6\z/, /\Alibpthread\.so\.0\z/,
                /\Alibdl\.so\.2\z/, /\Alibrt\.so\.1\z/, /\Alibc\.musl-/,
                /\Ald-linux-/, /\Alibgcc_s\.so\.1\z/],
    # macOS ships its own libraries under /usr/lib and its frameworks
    # under /System/Library/Frameworks; both are part of the runtime.
    'darwin' => [%r{\A/(usr/lib|System/Library/Frameworks)/}],
    # PE import tables need dumpbin, which no runner shell has on PATH; the
    # install smoke (rakelib/gem_smoke.rb) proves a Windows gem instead.
    'windows' => []
  }.freeze

  # Small, permissively licensed libraries a minimal base image does not
  # guarantee. They are copied out of the build container so the gem never
  # has to ask the user's system for them.
  VENDORED_SYSTEM_LIBS = [/\Alibz\.so\.1\z/, /\Alibbz2\.so\.1\.0\z/].freeze

  # A vendored library's file name: an ELF/Mach-O/PE shared object, which
  # can never be confused with the .rb sources in the same directory.
  BINARY_NAME = /\A[\w.+-]+\.(so(\.[\w.]+)?|dylib|dll)\z/.freeze

  LICENSES = {
    'librnp' => 'BSD-2-Clause (rnp), https://github.com/rnpgp/rnp/blob/' \
                "#{pin('librnp')}/LICENSE.md",
    'libbotan' => "BSD-2-Clause (Botan #{pin('botan')})",
    'libsexpp' => 'BSD-3-Clause (sexpp, linked statically into librnp)',
    'libz' => 'zlib license (zlib)',
    'libbz2' => 'BSD-4-Clause (bzip2)'
  }.freeze

  # ---- entry point -------------------------------------------------------

  def run
    prepare
    fetch_librnp
    build_botan unless botan_prefix?
    build_librnp
    vendor
    puts summary
  end

  # ---- configuration -----------------------------------------------------

  def workspace
    @workspace ||= File.expand_path('..', __dir__)
  end

  def vendor_dir
    File.join(workspace, 'lib', 'rnp', 'ffi')
  end

  def build_root
    @build_root ||= File.join(workspace, 'tmp', 'native')
  end

  def platform
    @platform ||= case RUBY_PLATFORM
                  when /darwin/i then 'darwin'
                  when /linux/i then 'linux'
                  when /mswin|mingw|cygwin/i then 'windows'
                  else raise "unsupported build host: #{RUBY_PLATFORM}"
                  end
  end

  def jobs
    ENV.fetch('BUILD_JOBS', Etc.nprocessors.to_s)
  end

  # An empty override means no override: the workflows pass LIBRNP_REF
  # through unconditionally, and a tag run has no input to carry.
  def librnp_ref
    override = ENV['LIBRNP_REF'].to_s
    override.empty? ? self.class.pin('librnp') : override
  end

  def botan_version
    override = ENV['BOTAN_VERSION'].to_s
    override.empty? ? self.class.pin('botan') : override
  end

  # A prebuilt Botan (vcpkg on Windows, a distro package elsewhere) replaces
  # the from-source build; librnp is pointed at its prefix as-is.
  def botan_prefix?
    !ENV['BOTAN_PREFIX'].to_s.empty?
  end

  def botan_prefix
    ENV['BOTAN_PREFIX'] || File.join(build_root, 'botan-prefix')
  end

  def rnp_prefix
    File.join(build_root, 'rnp-prefix')
  end

  # ---- helpers -----------------------------------------------------------

  # No shell anywhere: every argument reaches the tool verbatim, which is
  # what keeps values like "-DCMAKE_INSTALL_RPATH=$ORIGIN" and Botan's
  # "\$ORIGIN" ldflag intact through rake, docker and CI alike.
  def run!(*cmd, chdir: nil, env: {})
    puts "+ #{cmd.join(' ')}"
    options = { chdir: chdir }.compact
    ok = system(env, *cmd, **options)
    raise "command failed (#{cmd.first}): #{cmd.join(' ')}" unless ok

    nil
  end

  def sh_capture(*cmd)
    out = `#{cmd.map { |arg| Shellwords.escape(arg) }.join(' ')} 2>/dev/null`
    raise "command failed: #{cmd.join(' ')}" unless $CHILD_STATUS.success?

    out
  end

  def prepare
    FileUtils.mkdir_p(build_root)
    FileUtils.mkdir_p(vendor_dir)
    # macOS floor for everything built here: without it the tools use the
    # build machine's SDK default and the dylibs refuse to load on any
    # older macOS. CMake and clang both read this variable.
    ENV['MACOSX_DEPLOYMENT_TARGET'] ||= '11.0' if platform == 'darwin'
  end

  # GitHub tarball downloads intermittently answer with a non-gzip body
  # (rate limit, redirect HTML); the piped curl|tar form then fails with
  # "not in gzip format". Download to a file, check the magic, extract from
  # the file, and retry the whole cycle on any failure.
  def fetch_tarball(url, dest)
    attempts = 0
    begin
      attempts += 1
      Dir.mktmpdir('rnp-vendor') do |dir|
        tgz = File.join(dir, 'src.tar.gz')
        run!('curl', '-sfL', '--retry', '4', '--retry-delay', '2',
             '--retry-all-errors', '-o', tgz, url)
        magic = File.binread(tgz, 2)
        raise "downloaded #{url} is not gzip (got #{magic.bytes.inspect})" unless magic.bytes == [0x1f, 0x8b]

        run!('tar', '-xzf', tgz, '-C', dest, '--strip-components=1')
      end
    rescue StandardError => e
      raise if attempts >= 3

      warn "fetch attempt #{attempts} for #{url} failed (#{e.message}); retrying"
      retry
    end
  end

  # librnp's release tarballs do not carry the libsexpp submodule that the
  # G10 key store is built from, so that source comes from git.
  def fetch_librnp
    dest = File.join(build_root, "rnp-#{librnp_ref}")
    return @librnp_src = dest if Dir.exist?(File.join(dest, '.git'))

    FileUtils.rm_rf(dest)
    run!('git', 'clone', '--quiet', '--depth', '1', '--branch', librnp_ref,
         'https://github.com/rnpgp/rnp.git', dest)
    run!('git', '-C', dest, 'submodule', 'update', '--init', '--recursive')
    @librnp_src = dest
  end

  def fetch_botan
    dest = File.join(build_root, "botan-#{botan_version}")
    return dest if File.exist?(File.join(dest, 'configure.py'))

    FileUtils.rm_rf(dest)
    FileUtils.mkdir_p(dest)
    fetch_tarball(
      "https://codeload.github.com/randombit/botan/tar.gz/refs/tags/#{botan_version}",
      dest
    )
    dest
  end

  def librnp_src
    @librnp_src or raise 'fetch_librnp has not run'
  end

  # ---- Botan -------------------------------------------------------------

  def botan_args
    args = ["--prefix=#{botan_prefix}", '--build-targets=shared',
            '--without-documentation', '--no-install-python-module']
    args << "--cc=#{ENV['BOTAN_CC']}" if ENV['BOTAN_CC']
    args << "--cc-bin=#{ENV['BOTAN_CC_BIN']}" if ENV['BOTAN_CC_BIN']
    args << "--cpu=#{ENV['BOTAN_CPU']}" if ENV['BOTAN_CPU']
    args << "--os=#{ENV['BOTAN_OS']}" if ENV['BOTAN_OS']
    args << "--ldflags=#{linux_link_flags}" if platform == 'linux'
    args
  end

  # $ORIGIN so a vendored library resolves its neighbours inside the gem,
  # plus a static C++ runtime: a musl or slim-glibc host has no libstdc++
  # to offer, so none may be left as a dynamic dependency.
  def linux_link_flags
    '-static-libstdc++ -static-libgcc -Wl,-z,origin -Wl,-rpath,\\$ORIGIN'
  end

  def build_botan
    src = fetch_botan
    run!('python3', 'configure.py', *botan_args, chdir: src)
    run!('make', "-j#{jobs}", chdir: src)
    run!('make', 'install', chdir: src)
    relocate_botan
  end

  # Botan's soname: libbotan-<major>.<abi>.dylib / libbotan-<major>.so.<abi>,
  # from its own soname patterns (src/build-data/os/*.txt). The ABI revision
  # is whatever Botan's version.txt declares - it tracks the minor release
  # today, and reading it keeps that from becoming an assumption.
  def botan_soname
    major = botan_version.split('.').first
    if platform == 'darwin'
      "libbotan-#{major}.#{botan_abi_rev}.dylib"
    else
      "libbotan-#{major}.so.#{botan_abi_rev}"
    end
  end

  def botan_abi_rev
    version_txt = File.join(build_root, "botan-#{botan_version}",
                            'src', 'build-data', 'version.txt')
    declared = File.read(version_txt)[/release_so_abi_rev\s*=\s*(\d+)/, 1] if File.file?(version_txt)
    declared || botan_version.split('.')[1]
  end

  # Botan links its macOS install name as the build prefix's absolute path.
  # Rewrite it to @rpath/<its soname> before librnp is configured, so
  # librnp records a name that resolves inside the gem. The linker's
  # implicit signature does not survive the edit, so the dylib is re-signed.
  def relocate_botan
    return unless platform == 'darwin'

    link = File.join(botan_prefix, 'lib', botan_soname)
    lib = File.realpath(link)
    wanted = "@rpath/#{botan_soname}"
    current = sh_capture('otool', '-D', lib).lines.last.to_s.strip
    return if current == wanted

    run!('install_name_tool', '-id', wanted, lib)
    sign(lib)
  end

  # ---- librnp ------------------------------------------------------------

  def cmake_args
    args = [
      '-S', librnp_src, '-B', File.join(build_root, 'rnp-build'),
      '-DCMAKE_BUILD_TYPE=Release',
      '-DBUILD_SHARED_LIBS=ON',
      '-DBUILD_TESTING=OFF',
      '-DENABLE_DOC=OFF',
      '-DDOWNLOAD_GTEST=OFF',
      # libsopv is a separate verification-only library the Ruby binding
      # never touches; leaving it out keeps each gem to one librnp.
      '-DENABLE_SOPV=OFF',
      "-DENABLE_G10=#{ENV.fetch('ENABLE_G10', 'ON')}",
      '-DCRYPTO_BACKEND=botan3',
      "-DCMAKE_PREFIX_PATH=#{botan_prefix}",
      "-DCMAKE_INSTALL_PREFIX=#{rnp_prefix}",
      '-DCMAKE_INSTALL_LIBDIR=lib',
      # The libraries are copied out of this prefix into the gem, so their
      # run path has to be relative from the very start.
      '-DCMAKE_BUILD_WITH_INSTALL_RPATH=ON',
      "-DCMAKE_INSTALL_RPATH=#{platform == 'darwin' ? '@loader_path' : '$ORIGIN'}"
    ]
    args << "-DCMAKE_SHARED_LINKER_FLAGS=#{linux_link_flags}" if platform == 'linux'
    # The Windows leg appends the vcpkg toolchain file and a static CRT here.
    args + ENV['RNP_CMAKE_EXTRA'].to_s.split
  end

  def build_librnp
    build = File.join(build_root, 'rnp-build')
    FileUtils.rm_rf(build)
    FileUtils.rm_rf(rnp_prefix)
    run!('cmake', *cmake_args)
    run!('cmake', '--build', build, '--config', 'Release', "-j#{jobs}",
         '--target', 'librnp')
    run!('cmake', '--install', build, '--config', 'Release', '--component', 'runtime')
  end

  # ---- vendoring ---------------------------------------------------------

  # Only build products are ever removed from the vendor directory: the
  # Ruby sources that live beside them (lib/rnp/ffi/librnp.rb) are never
  # touched, and a glob can never be the thing that decides - "librnp*"
  # matches librnp.rb too. Match on the extension a vendored library has,
  # or on the manifest's exact name.
  def clean_vendor_dir
    Dir.children(vendor_dir).each do |entry|
      next unless entry == 'VENDOR.txt' || entry.match?(BINARY_NAME)

      FileUtils.rm_f(File.join(vendor_dir, entry))
    end
  end

  # The name a loader asks for: the ELF SONAME, or the Mach-O install name
  # minus its @rpath/ prefix. A PE DLL has neither - its file name is what
  # LoadLibrary wants. Vendoring under that name is what lets a dependent
  # library resolve the file by name inside the gem.
  def soname_of(path)
    case platform
    when 'darwin'
      sh_capture('otool', '-D', path).lines.last.to_s.strip
                                     .sub(%r{\A@rpath/}, '').split('/').last
    when 'windows'
      File.basename(path)
    else
      sh_capture('readelf', '-d', path)[/SONAME.*?\[(.+)\]/, 1]
    end
  end

  # Every dynamic dependency, as a bare file name: Mach-O install names
  # lose their @rpath/ prefix, ELF NEEDED entries already are bare names.
  def needed_libraries(path)
    if platform == 'darwin'
      sh_capture('otool', '-L', path).lines.drop(1)
                                     .map { |line| line.strip.split.first }
                                     .reject { |name| name.start_with?('@rpath/librnp') }
                                     .map { |name| name.sub(%r{\A@rpath/}, '') }
    else
      sh_capture('readelf', '-d', path).scan(/NEEDED.*?\[(.+)\]/).flatten
    end
  end

  # Copy the real bytes behind a soname into the vendor directory under
  # that soname: the name is what the loader asks for, and a symlink chain
  # does not survive packaging.
  def vendor_library(source)
    name = soname_of(source) || File.basename(source)
    target = File.join(vendor_dir, name)
    FileUtils.cp(File.realpath(source), target)
    sign(target)
    name
  end

  def sign(path)
    return unless platform == 'darwin'

    run!('codesign', '--force', '--sign', '-', path)
  end

  def librnp_installed
    dirs = platform == 'windows' ? %w[bin lib] : %w[lib]
    pattern = platform == 'windows' ? 'rnp.dll' : 'librnp.so*'
    pattern = 'librnp.*.dylib' if platform == 'darwin'
    real = dirs.flat_map { |dir| Dir.glob(File.join(rnp_prefix, dir, pattern)) }
               .reject { |path| File.symlink?(path) }
    raise "librnp was not installed under #{rnp_prefix}" if real.empty?

    real.first
  end

  def find_system_lib(name)
    dirs = ['/lib', '/usr/lib', '/usr/local/lib']
    dirs += Dir.glob('/usr/lib/*-linux-*') + Dir.glob('/lib/*-linux-*')
    dirs.map { |dir| File.join(dir, name) }.find { |path| File.file?(path) }
  end

  def runtime_library?(name)
    RUNTIME_LIBS.fetch(platform).any? { |pattern| name.match?(pattern) }
  end

  # Where a dependency of the vendored librnp can be copied from: a build
  # prefix, or the build container's own small system libraries. Anything
  # else is fatal, because it would leave a platform gem depending on the
  # user's system - exactly what these gems exist to avoid.
  def dependency_source(name)
    source = File.join(botan_prefix, 'lib', name)
    return source if File.exist?(source)

    found = find_system_lib(name)
    return found if found

    raise "#{name} is needed by librnp but is neither built here, a " \
          'vendored system library, nor part of the platform runtime'
  end

  def vendor_dependencies(librnp)
    return [] if platform == 'windows'

    needed_libraries(librnp).each_with_object([]) do |name, vendored|
      next if runtime_library?(name) || vendored.include?(name)

      source = dependency_source(name)
      warn "vendoring #{name} from #{source}" unless name.start_with?('libbotan')
      vendored << vendor_library(source)
    end
  end

  def vendor
    clean_vendor_dir
    librnp = librnp_installed
    files = [vendor_library(librnp)] + vendor_dependencies(librnp)
    write_manifest(files)
  end

  def write_manifest(files)
    # Two spaces, matching the `#{list}` line's own indentation inside the
    # squiggly heredoc below.
    list = files.map do |file|
      "#{file}  (#{File.size(File.join(vendor_dir, file))} bytes)"
    end.join("\n  ")
    licences = LICENSES.map { |name, lic| "  #{name.ljust(12)} #{lic}" }.join("\n")
    File.write(File.join(vendor_dir, 'VENDOR.txt'), <<~TEXT)
      Native libraries vendored into this gem by rakelib/vendor_librnp.rb

      #{licences}

      Files
        #{list}

      librnp #{librnp_ref} and Botan #{botan_version} are linked with a
      relative run path ($ORIGIN on ELF, @loader_path on Mach-O), so they
      resolve each other from this directory and need no system install.

      Rebuild (README.adoc has the full picture):

        ruby rakelib/vendor_librnp.rb
    TEXT
  end

  def summary
    files = Dir.children(vendor_dir).reject { |f| f.end_with?('.rb') }.sort
    "vendored into #{vendor_dir}:\n  #{files.join("\n  ")}"
  end
end

LibrnpVendorer.new.run if $PROGRAM_NAME == __FILE__
