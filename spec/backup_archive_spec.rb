# frozen_string_literal: true

require 'spec_helper'

# backup_archive_create and backup_archive_load are exercised together: an
# archive only exists through create and is restored through load.
# rubocop:disable-next RSpec/DescribeClass -- describes the backup archive methods
describe 'backup archives',
         skip: !(LibRnp::HAVE_RNP_BACKUP_ARCHIVE_CREATE &&
                 LibRnp::HAVE_RNP_BACKUP_ARCHIVE_LOAD) do
  let(:rnp) { new_rnp }

  def generate_key(rnp, userid, usage)
    op = rnp.start_generate(type: 'RSA')
    op.options = { userid: userid, bits: 2048, usage: usage }
    op.execute
  end

  def create_archive(backup_key:, signing_key:, encryption_key:, rnp: new_rnp,
                     **options)
    rnp.backup_archive_create(backup_key, signing_key: signing_key,
                                          encryption_key: encryption_key,
                                          **options)
  end

  def load_archive(archive, encryption_key:, signing_key:)
    other = new_rnp
    other.import_keys(input: Rnp::Input.from_string(encryption_key.export_secret))
    other.import_keys(input: Rnp::Input.from_string(signing_key.export_public))
    other.backup_archive_load(
      input: Rnp::Input.from_string(archive),
      decryption_key: other.find_key(userid: 'encryptor <enc@example.com>'),
      signing_key: other.find_key(userid: 'signer <signer@example.com>')
    )
    other
  end

  it 'round-trips a secret key through an archive' do
    backup_key = generate_key(rnp, 'backed-up <bu@example.com>', 'sign')
    signing_key = generate_key(rnp, 'signer <signer@example.com>', 'sign')
    encryption_key = generate_key(rnp, 'encryptor <enc@example.com>', 'encrypt')

    archive = create_archive(backup_key: backup_key,
                             signing_key: signing_key,
                             encryption_key: encryption_key)
    expect(archive).to be_a(String)
    expect(archive).not_to be_empty

    other = load_archive(archive,
                         encryption_key: encryption_key,
                         signing_key: signing_key)
    recovered = other.find_key(userid: 'backed-up <bu@example.com>')
    expect(recovered).not_to be_nil
    expect(recovered.secret_key_present?).to be true
    expect(recovered.fingerprint).to eql backup_key.fingerprint

    # the recovered key signs, and the signature verifies with its public part
    message = other.sign(input: Rnp::Input.from_string('backup data'),
                         signers: recovered)
    output = Rnp::Output.to_string
    verify = other.start_verify(input: Rnp::Input.from_string(message),
                                output: output)
    verify.execute
    expect(verify.signatures.map(&:good?)).to all(be true)
    expect(output.string).to eql 'backup data'
  end

  it 'accepts explicit hash, cipher and AEAD parameters' do
    backup_key = generate_key(rnp, 'backed-up <bu@example.com>', 'sign')
    signing_key = generate_key(rnp, 'signer <signer@example.com>', 'sign')
    encryption_key = generate_key(rnp, 'encryptor <enc@example.com>', 'encrypt')

    archive = create_archive(backup_key: backup_key,
                             signing_key: signing_key,
                             encryption_key: encryption_key,
                             hash: 'SHA512',
                             cipher: 'AES256',
                             aead: 'OCB')
    other = load_archive(archive,
                         encryption_key: encryption_key,
                         signing_key: signing_key)
    recovered = other.find_key(userid: 'backed-up <bu@example.com>')
    expect(recovered.secret_key_present?).to be true
  end

  it 'rejects an archive signed with another key' do
    backup_key = generate_key(rnp, 'backed-up <bu@example.com>', 'sign')
    signing_key = generate_key(rnp, 'signer <signer@example.com>', 'sign')
    encryption_key = generate_key(rnp, 'encryptor <enc@example.com>', 'encrypt')
    other_signer = generate_key(rnp, 'other <other@example.com>', 'sign')

    archive = create_archive(backup_key: backup_key,
                             signing_key: signing_key,
                             encryption_key: encryption_key)

    other = new_rnp
    other.import_keys(input: Rnp::Input.from_string(encryption_key.export_secret))
    other.import_keys(input: Rnp::Input.from_string(other_signer.export_public))
    expect do
      other.backup_archive_load(
        input: Rnp::Input.from_string(archive),
        decryption_key: other.find_key(userid: 'encryptor <enc@example.com>'),
        signing_key: other.find_key(userid: 'other <other@example.com>')
      )
    end.to raise_error(Rnp::Error)
    expect(other.find_key(userid: 'backed-up <bu@example.com>')).to be_nil
  end

  it 'writes the archive to an output' do
    backup_key = generate_key(rnp, 'backed-up <bu@example.com>', 'sign')
    signing_key = generate_key(rnp, 'signer <signer@example.com>', 'sign')
    encryption_key = generate_key(rnp, 'encryptor <enc@example.com>', 'encrypt')

    output = Rnp::Output.to_string
    result = create_archive(backup_key: backup_key,
                            signing_key: signing_key,
                            encryption_key: encryption_key,
                            output: output)
    expect(result).to be_nil
    expect(output.string).not_to be_empty
  end
end
