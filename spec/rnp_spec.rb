# frozen_string_literal: true

# (c) 2018,2019 Ribose Inc.

require 'set'

require 'spec_helper'

describe Rnp do
  it 'has a version number' do
    expect(Rnp::VERSION).not_to be nil
  end

  it 'responds to inspect' do
    rnp = new_rnp
    expect(rnp.class.instance_methods(false).include?(:inspect)).to be true
    expect(rnp.inspect.class).to eql String
    expect(rnp.inspect.length).to be >= 1
  end

  describe Rnp.instance_method(:public_key_count) do
    let(:rnp) { new_rnp }

    it 'is 0 before loading any keys' do
      expect(rnp.public_key_count).to be 0
    end

    it 'has the expected value after loading keys' do
      rnp.load_keys(
        format: 'GPG',
        input: Rnp::Input.from_path('spec/data/keyrings/gpg/pubring.gpg'),
        public_keys: true,
        secret_keys: false
      )
      expect(rnp.public_key_count).to be 7
    end
  end

  describe Rnp.instance_method(:secret_key_count) do
    let(:rnp) { new_rnp }

    it 'is 0 before loading any keys' do
      expect(rnp.secret_key_count).to be 0
    end

    it 'has the expected value after loading keys' do
      rnp.load_keys(
        format: 'GPG',
        input: Rnp::Input.from_path('spec/data/keyrings/gpg/secring.gpg'),
        public_keys: false,
        secret_keys: true
      )
      expect(rnp.secret_key_count).to be 7
    end
  end

  describe Rnp.instance_method(:find_key) do
    let(:rnp) do
      rnp = new_rnp
      rnp.load_keys(format: 'GPG',
                    input: Rnp::Input.from_path('spec/data/keyrings/gpg/pubring.gpg'))
      rnp
    end

    it 'returns nil for keys that do not exist' do
      expect(rnp.find_key(userid: 'noexist')).to eql nil
    end

    it 'raises an error for invalid search criteria' do
      expect { rnp.find_key(badid: 'noexist') }.to raise_error(Rnp::Error)
    end

    it 'finds keys by userid' do
      expect(rnp.find_key(userid: 'key0-uid2').class).to eql Rnp::Key
    end

    it 'finds keys by keyid' do
      expect(rnp.find_key(keyid: '8A05B89FAD5ADED1').class).to eql Rnp::Key
    end

    it 'finds keys by fingerprint' do
      key = rnp.find_key(
        fingerprint: 'BE1C4AB951F4C2F6B604C7F82FCADF05FFA501BB'
      )
      expect(key.class).to eql Rnp::Key
      expect(key.keyid).to eql '2FCADF05FFA501BB'
    end
  end

  describe Rnp.instance_method(:load_keys) do
    it 'loads only public keys when specified' do
      rnp = new_rnp
      rnp.load_keys(format: 'GPG',
                    input: Rnp::Input.from_path('spec/data/keyrings/gpg/secring.gpg'),
                    public_keys: true, secret_keys: false)
      expect(rnp.keyids.size).to be 7
    end

    it 'loads only secret keys when specified' do
      rnp = new_rnp
      rnp.load_keys(format: 'GPG',
                    input: Rnp::Input.from_path('spec/data/keyrings/gpg/pubring.gpg'),
                    public_keys: false, secret_keys: true)
      expect(rnp.keyids.size).to be 0
    end

    it 'loads all keys when specified' do
      rnp = new_rnp
      # pub
      rnp.load_keys(format: 'GPG',
                    input: Rnp::Input.from_path('spec/data/keyrings/gpg/pubring.gpg'),
                    public_keys: true, secret_keys: true)
      expect(rnp.keyids.size).to be 7
      rnp.keyids.each do |keyid|
        key = rnp.find_key(keyid: keyid)
        expect(key.public_key_present?).to be true
        expect(key.secret_key_present?).to be false
      end
      # sec
      rnp.load_keys(format: 'GPG',
                    input: Rnp::Input.from_path('spec/data/keyrings/gpg/secring.gpg'),
                    public_keys: true, secret_keys: true)
      rnp.keyids.each do |keyid|
        key = rnp.find_key(keyid: keyid)
        expect(key.public_key_present?).to be true
        expect(key.secret_key_present?).to be true
      end
    end
  end # load_keys

  describe Rnp.instance_method(:unload_keys),
           skip: !LibRnp::HAVE_RNP_UNLOAD_KEYS do
    let(:rnp) do
      rnp = new_rnp
      rnp.load_keys(
        format: "GPG",
        input: Rnp::Input.from_path("spec/data/keyrings/gpg/secring.gpg"),
        public_keys: true, secret_keys: true
      )
      expect(rnp.keyids.size).to be 7
      rnp.keyids.each do |keyid|
        key = rnp.find_key(keyid: keyid)
        expect(key.public_key_present?).to be true
        expect(key.secret_key_present?).to be true
      end
      rnp
    end

    it "unloads only public keys when specified" do
      rnp.unload_keys(public_keys: true, secret_keys: false)
      expect(rnp.keyids.size).to be 7
      rnp.keyids.each do |keyid|
        key = rnp.find_key(keyid: keyid)
        expect(key.public_key_present?).to be false
        expect(key.secret_key_present?).to be true
      end
    end

    it "unloads only secret keys when specified" do
      rnp.unload_keys(public_keys: false, secret_keys: true)
      expect(rnp.keyids.size).to be 7
      rnp.keyids.each do |keyid|
        key = rnp.find_key(keyid: keyid)
        expect(key.public_key_present?).to be true
        expect(key.secret_key_present?).to be false
      end
    end

    it "unloads all keys when specified" do
      rnp.unload_keys
      expect(rnp.keyids.size).to be 0
    end
  end

  describe Rnp.instance_method(:save_keys) do
    it 'saves only public keys when specified' do
      rnp = new_rnp
      rnp.load_keys(format: 'GPG',
                    input: Rnp::Input.from_path('spec/data/keyrings/gpg/pubring.gpg'))
      rnp.load_keys(format: 'GPG',
                    input: Rnp::Input.from_path('spec/data/keyrings/gpg/secring.gpg'))

      output = Rnp::Output.to_string
      rnp.save_keys(format: 'GPG',
                    output: output,
                    public_keys: true, secret_keys: false)
      saved = output.string
      rnp = new_rnp
      rnp.load_keys(format: 'GPG',
                    input: Rnp::Input.from_string(saved),
                    public_keys: true, secret_keys: true)
      expect(rnp.keyids.size).to eql 7
      rnp.keyids.each do |keyid|
        key = rnp.find_key(keyid: keyid)
        expect(key.public_key_present?).to be true
        expect(key.secret_key_present?).to be false
      end
    end

    it 'saves only secret keys when specified' do
      rnp = new_rnp
      rnp.load_keys(format: 'GPG',
                    input: Rnp::Input.from_path('spec/data/keyrings/gpg/pubring.gpg'))
      rnp.load_keys(format: 'GPG',
                    input: Rnp::Input.from_path('spec/data/keyrings/gpg/secring.gpg'))

      output = Rnp::Output.to_string
      rnp.save_keys(format: 'GPG',
                    output: output,
                    public_keys: false, secret_keys: true)
      saved = output.string
      rnp = new_rnp
      rnp.load_keys(format: 'GPG',
                    input: Rnp::Input.from_string(saved),
                    public_keys: true, secret_keys: true)
      expect(rnp.keyids.size).to eql 7
      rnp.keyids.each do |keyid|
        key = rnp.find_key(keyid: keyid)
        expect(key.public_key_present?).to be true
        expect(key.secret_key_present?).to be true
      end
    end

    it 'saves all keys when specified' do
      rnp = new_rnp
      rnp.load_keys(format: 'GPG',
                    input: Rnp::Input.from_path('spec/data/keyrings/gpg/pubring.gpg'))
      rnp.load_keys(format: 'GPG',
                    input: Rnp::Input.from_path('spec/data/keyrings/gpg/secring.gpg'))

      output = Rnp::Output.to_string
      rnp.save_keys(format: 'GPG',
                    output: output,
                    public_keys: true, secret_keys: true)
      saved = output.string
      rnp = new_rnp
      rnp.load_keys(format: 'GPG',
                    input: Rnp::Input.from_string(saved),
                    public_keys: true, secret_keys: true)
      expect(rnp.keyids.size).to eql 7
      rnp.keyids.each do |keyid|
        key = rnp.find_key(keyid: keyid)
        expect(key.public_key_present?).to be true
        expect(key.secret_key_present?).to be true
      end
    end
  end # save_keys

  describe Rnp.instance_method(:userids) do
    let(:rnp) do
      rnp = new_rnp
      rnp.load_keys(format: 'GPG',
                    input: Rnp::Input.from_path('spec/data/keyrings/gpg/pubring.gpg'))
      rnp
    end
    let(:expected) do
      Set.new(%w[key0-uid0 key0-uid1 key0-uid2 key1-uid0 key1-uid1 key1-uid2])
    end

    it 'has the expected count' do
      expect(rnp.userids.size).to eql 6
    end

    it 'contains the expected values' do
      expect(Set.new(rnp.userids)).to eql expected
    end

    describe Rnp.instance_method(:each_userid) do
      it 'returns an enumerator if not given a block' do
        expect(rnp.each_userid.class).to eql Enumerator
        expect(Set.new(rnp.each_userid.to_a)).to eql expected
      end

      it 'correctly yields when given a block' do
        uids = Set.new
        rnp.each_userid { |userid| uids << userid }
        expect(uids).to eql expected
      end
    end # each_userid
  end # userids

  describe Rnp.instance_method(:keyids) do
    let(:rnp) do
      rnp = new_rnp
      rnp.load_keys(format: 'GPG',
                    input: Rnp::Input.from_path('spec/data/keyrings/gpg/pubring.gpg'))
      rnp
    end
    let(:expected) do
      Set.new(%w[7BC6709B15C23A4A 1ED63EE56FADC34D 1D7E8A5393C997A8
                 8A05B89FAD5ADED1 2FCADF05FFA501BB 54505A936A4A970E
                 326EF111425D14A5])
    end

    it 'has the expected count' do
      expect(rnp.keyids.size).to eql 7
    end

    it 'contains the expected values' do
      expect(Set.new(rnp.keyids)).to eql expected
    end

    describe Rnp.instance_method(:each_keyid) do
      it 'returns an enumerator if not given a block' do
        expect(rnp.each_keyid.class).to eql Enumerator
        expect(Set.new(rnp.each_keyid.to_a)).to eql expected
      end

      it 'correctly yields when given a block' do
        keyids = Set.new
        rnp.each_keyid { |keyid| keyids << keyid }
        expect(keyids).to eql expected
      end
    end # each_keyid
  end # keyids

  describe Rnp.instance_method(:fingerprints) do
    let(:rnp) do
      rnp = new_rnp
      rnp.load_keys(format: 'GPG',
                    input: Rnp::Input.from_path('spec/data/keyrings/gpg/pubring.gpg'))
      rnp
    end
    let(:expected) do
      Set.new(%w[e95a3cbf583aa80a2ccc53aa7bc6709b15c23a4a
                 e332b27caf4742a11baa677f1ed63ee56fadc34d
                 c5b15209940a7816a7af3fb51d7e8a5393c997a8
                 5cd46d2a0bd0b8cfe0b130ae8a05b89fad5aded1
                 be1c4ab951f4c2f6b604c7f82fcadf05ffa501bb
                 a3e94de61a8cb229413d348e54505a936a4a970e
                 57f8ed6e5c197db63c60ffaf326ef111425d14a5].map(&:upcase))
    end

    it 'has the expected count' do
      expect(rnp.fingerprints.size).to eql 7
    end

    it 'contains the expected values' do
      expect(Set.new(rnp.fingerprints)).to eql expected
    end

    describe Rnp.instance_method(:each_fingerprint) do
      it 'returns an enumerator if not given a block' do
        expect(rnp.each_fingerprint.class).to eql Enumerator
        expect(Set.new(rnp.each_fingerprint.to_a)).to eql expected
      end

      it 'correctly yields when given a block' do
        fingerprints = Set.new
        rnp.each_fingerprint { |fpr| fingerprints << fpr }
        expect(fingerprints).to eql expected
      end
    end # each_fingerprint
  end # fingerprints

  describe Rnp.instance_method(:keys) do
    let(:rnp) do
      rnp = new_rnp
      rnp.load_keys(format: 'GPG',
                    input: Rnp::Input.from_path('spec/data/keyrings/gpg/pubring.gpg'))
      rnp
    end

    it 'returns all keys as Rnp::Key objects' do
      keys = rnp.keys
      expect(keys.size).to eql 7
      expect(keys).to all(be_a(Rnp::Key))
      expect(Set.new(keys.map(&:fingerprint))).to eql Set.new(rnp.fingerprints)
    end
  end # keys

  describe Rnp.instance_method(:each_key) do
    let(:rnp) do
      rnp = new_rnp
      rnp.load_keys(format: 'GPG',
                    input: Rnp::Input.from_path('spec/data/keyrings/gpg/pubring.gpg'))
      rnp
    end

    it 'returns an enumerator if not given a block' do
      expect(rnp.each_key).to be_a(Enumerator)
      expect(rnp.each_key.map(&:class).uniq).to eql [Rnp::Key]
    end

    it 'yields each key when given a block' do
      fingerprints = Set.new
      rnp.each_key { |key| fingerprints << key.fingerprint }
      expect(fingerprints).to eql Set.new(rnp.fingerprints)
    end
  end # each_key

  describe Rnp.instance_method(:grips) do
    let(:rnp) do
      rnp = new_rnp
      rnp.load_keys(format: 'GPG',
                    input: Rnp::Input.from_path('spec/data/keyrings/gpg/pubring.gpg'))
      rnp
    end

    it 'has the expected count' do
      expect(rnp.fingerprints.size).to eql 7
    end

    it "contains the expected values",
       skip: !Rnp.has?("dsa-elg-grip-calc") do
      expect(rnp.grips).to eql %w[
        66D6A0800A3FACDE0C0EB60B16B3669ED380FDFA
        D9839D61EDAF0B3974E0A4A341D6E95F3479B9B7
        B1CC352FEF9A6BD4E885B5351840EF9306D635F0
        E7C8860B70DC727BED6DB64C633683B41221BB40
        B2A7F6C34AA2C15484783E9380671869A977A187
        43C01D6D96BE98C3C87FE0F175870ED92DE7BE45
        8082FE753013923972632550838A5F13D81F43B9
      ]
    end
  end # grips

  describe Rnp.instance_method(:generate_key) do
    describe 'generating a lone primary' do
      before do
        @rnp = new_rnp
        @generated = @rnp.generate_key(
          primary: {
            type: 'ECDSA',
            curve: 'NIST P-256',
            userid: 'testuser',
            usage: ['sign']
          }
        )
        @key = @generated[:primary]
        @json = @key.json
      end

      it 'only generated a single key' do
        expect(@generated.size).to be 1
      end

      it 'has the correct type' do
        expect(@json['type']).to eql 'ECDSA'
      end

      it 'has the correct curve' do
        expect(@json['curve']).to eql 'NIST P-256'
      end

      it 'has the correct creation time' do
        expect(Time.now.to_i - @json['creation time']).to be <= 30.0
      end

      it 'has the correct usage' do
        expect(@json['usage']).to eql ['sign']
      end

      it 'has both public and secret parts' do
        expect(@key.public_key_present?).to be true
        expect(@key.secret_key_present?).to be true
      end

      it 'has the correct userid' do
        expect(@key.primary_userid).to eql 'testuser'
      end
    end

    describe 'time-valued expiration' do
      it 'accepts Time, Date, and DateTime' do
        require 'date'
        values = [Time.now + 60, Date.today + 1, DateTime.now + 60]
        values.each do |value|
          rnp = new_rnp
          generated = rnp.generate_key(
            primary: {
              type: 'ECDSA',
              curve: 'NIST P-256',
              userid: 'testuser',
              usage: ['sign'],
              expiration: value
            }
          )
          expect(generated[:primary]).to be_a(Rnp::Key)
        end
      end

      it 'accepts a string expiration key' do
        value = Time.now + 60
        rnp = new_rnp
        generated = rnp.generate_key(
          'primary' => {
            'type' => 'ECDSA',
            'curve' => 'NIST P-256',
            'userid' => 'testuser',
            'usage' => ['sign'],
            'expiration' => value
          }
        )
        expect(generated[:primary]).to be_a(Rnp::Key)
      end

      it 'raises a descriptive RangeError beyond uint32' do
        rnp = new_rnp
        expect do
          rnp.generate_key(
            primary: {
              type: 'ECDSA',
              curve: 'NIST P-256',
              userid: 'testuser',
              usage: ['sign'],
              expiration: 2**32
            }
          )
        end.to raise_error(RangeError, /outside the supported range/)
      end
    end
  end # generate_key
end

describe Rnp.method(:generate_key_json) do
  it 'normalizes Time, Date, DateTime, and string expiration keys' do
    require 'date'
    values = [Time.now + 60, Date.today + 1, DateTime.now + 60]
    values.each do |value|
      payload = {
        primary: { expiration: value },
        'sub' => { 'expiration' => value }
      }
      json = JSON.parse(Rnp.generate_key_json(payload))
      expect(json.dig('primary', 'expiration')).to eql value.to_time.to_i
      expect(json.dig('sub', 'expiration')).to eql value.to_time.to_i
    end
  end
end


describe Rnp.instance_method(:request_password),
         skip: !LibRnp::HAVE_RNP_REQUEST_PASSWORD do
  let(:rnp) do
    rnp = new_rnp
    rnp.load_keys(format: 'GPG',
                  input: Rnp::Input.from_path('spec/data/keyrings/gpg/secring.gpg'))
    rnp
  end

  it 'requests a password via the password provider' do
    received = nil
    rnp.password_provider = lambda do |key, reason|
      received = [key&.keyid, reason]
      'the-password'
    end
    key = rnp.find_key(userid: 'key0-uid1')
    expect(rnp.request_password('test context', key: key)).to eql 'the-password'
    expect(received).to eql [key.keyid, 'test context']
  end

  it 'works without a key' do
    rnp.password_provider = 'literal-password'
    expect(rnp.request_password('custom context')).to eql 'literal-password'
  end

  it 'raises an error when no password is provided' do
    rnp.password_provider = nil
    expect do
      rnp.request_password('custom context')
    end.to raise_error(Rnp::Error)
  end
end

describe 'operation input/output lifetime' do
  let(:rnp) do
    rnp = new_rnp
    rnp.load_keys(format: 'GPG',
                  input: Rnp::Input.from_path('spec/data/keyrings/gpg/secring.gpg'))
    rnp.password_provider = 'password'
    rnp
  end
  let(:key) { rnp.find_key(userid: 'key0-uid1') }

  it 'retains the input and output of a verify operation until execute' do
    signature = rnp.sign(input: Rnp::Input.from_string('data'),
                         signers: [key],
                         armored: false)
    verify = rnp.start_verify(input: Rnp::Input.from_string(signature),
                              output: Rnp::Output.to_null)
    GC.start
    expect { verify.execute }.to_not raise_error
  end

  it 'retains the input and output of a sign operation until execute' do
    sign = rnp.start_sign(input: Rnp::Input.from_string('data'),
                          output: Rnp::Output.to_string)
    sign.add_signer(key)
    GC.start
    expect { sign.execute }.to_not raise_error
  end

  it 'retains the input and output of an encrypt operation until execute' do
    encrypt = rnp.start_encrypt(input: Rnp::Input.from_string('data'),
                                output: Rnp::Output.to_string)
    encrypt.add_recipient(key)
    GC.start
    expect { encrypt.execute }.to_not raise_error
  end
end
