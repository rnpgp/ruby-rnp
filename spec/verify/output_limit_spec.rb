# frozen_string_literal: true

require 'spec_helper'

# rubocop:disable-next RSpec/DescribeClass -- exercises Rnp::Verify#output_limit=
describe 'the decompression limit of verification',
         skip: !LibRnp::HAVE_RNP_OP_VERIFY_SET_OUTPUT_LIMIT do
  let(:rnp) { Rnp.new }
  let(:signer) do
    op = rnp.start_generate(type: 'ED25519')
    op.options = { userid: 'limit <limit@example.com>' }
    op.execute
  end

  def signed_message
    rnp.sign(input: Rnp::Input.from_string('x' * 1000), signers: signer,
             compression: { algorithm: 'ZIP', level: 6 })
  end

  def verify_with_limit(message, limit)
    verify = rnp.start_verify(input: Rnp::Input.from_string(message))
    verify.output_limit = limit
    verify.execute
    verify
  end

  it 'allows a message below the limit' do
    expect(verify_with_limit(signed_message, 100_000).good?).to be true
  end

  it 'rejects a message above the limit' do
    expect { verify_with_limit(signed_message, 10) }.to raise_error(Rnp::Error)
  end

  it 'disables the limit with zero' do
    expect(verify_with_limit(signed_message, 0).good?).to be true
  end
end
