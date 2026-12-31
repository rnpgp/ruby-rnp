# frozen_string_literal: true

require 'spec_helper'

# rubocop:disable-next RSpec/DescribeClass -- exercises the Rnp entropy class methods
describe 'the human-readable entropy encoding',
         skip: !(LibRnp::HAVE_RNP_ENTROPY_ENCODE_HUMAN_READABLE &&
                 LibRnp::HAVE_RNP_ENTROPY_DECODE_HUMAN_READABLE &&
                 LibRnp::HAVE_RNP_ENTROPY_ENCODING_VALIDATE) do
  let(:rnp) { Rnp.new }

  it 'round-trips with the default parameters' do
    structured, flat = rnp.entropy_encode_human_readable
    expect(structured).to include(' ')
    # 256 bits of entropy in a 16-character alphabet is 64 characters
    expect(flat.length).to be 64
    expect(Rnp.entropy_decode_human_readable(structured)).to eql flat
    expect(Rnp.entropy_encoding_valid?(structured)).to be true
  end

  it 'detects a tampered encoding' do
    structured, = rnp.entropy_encode_human_readable
    tampered = structured.sub('0', '1')
    expect(tampered).not_to eql structured
    expect { Rnp.entropy_decode_human_readable(tampered) }.to raise_error(Rnp::Error)
    expect { Rnp.entropy_encoding_valid?(tampered) }.to raise_error(Rnp::Error)
  end

  it 'honors a custom alphabet and parameters' do
    alphabet = '0123456789HKNPWX'
    structured, flat = rnp.entropy_encode_human_readable(
      alphabet: alphabet,
      entropy_bits: 256,
      group_size: 4,
      checksum_bits: 16,
      checksum_id: '!',
      separator: '-'
    )
    expect(flat.length).to be 64
    expect(flat.chars).to all(satisfy { |char| alphabet.include?(char) })
    expect(
      Rnp.entropy_decode_human_readable(
        structured,
        alphabet: alphabet,
        entropy_bits: 256,
        group_size: 4,
        checksum_bits: 16,
        checksum_id: '!',
        separator: '-'
      )
    ).to eql flat
  end

  it 'decodes groups that were entered out of order' do
    structured, flat = rnp.entropy_encode_human_readable
    groups = structured.split
    expect(groups.size).to be > 3
    groups[1], groups[2] = groups[2], groups[1]
    expect(Rnp.entropy_decode_human_readable(groups.join(' '))).to eql flat
  end

  it 'rejects invalid parameters' do
    # an alphabet size that is not a power of two
    expect do
      rnp.entropy_encode_human_readable(alphabet: 'ABC')
    end.to raise_error(Rnp::Error)
    # a checksum longer than the SHA-256 digest it is taken from
    expect do
      rnp.entropy_encode_human_readable(entropy_bits: 512, checksum_bits: 512)
    end.to raise_error(Rnp::Error)
  end
end
