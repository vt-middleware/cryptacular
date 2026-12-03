/* See LICENSE for licensing and NOTICE for copyright. */
package org.cryptacular.codec;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import org.cryptacular.EncodingException;
import org.cryptacular.FailListener;
import org.cryptacular.util.ByteUtil;
import org.cryptacular.util.CodecUtil;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Listeners;
import org.testng.annotations.Test;
import static org.assertj.core.api.Assertions.*;

/**
 * Unit test for {@link Base64Decoder}.
 *
 * @author  Middleware Services
 */
@Listeners(FailListener.class)
public class Base32DecoderTest
{
  @DataProvider(name = "encoded-data")
  public Object[][] getEncodedData()
  {
    final Base32Decoder unpadded = new Base32Decoder(false);
    return
      new Object[][] {
        new Object[] {
          new Base32Decoder(),
          "",
          new byte[0],
        },
        new Object[] {
          new Base32Decoder(),
          "AA",
          new byte[1],
        },
        new Object[] {
          new Base32Decoder(),
          "AAAA",
          new byte[2],
        },
        new Object[] {
          new Base32Decoder(),
          "AAAAA",
          new byte[3],
        },
        new Object[] {
          new Base32Decoder(),
          "AAAAAAA",
          new byte[4],
        },
        new Object[] {
          new Base32Decoder(),
          "AAAAAAAA",
          new byte[5],
        },
        new Object[] {
          new Base32Decoder(),
          "AAAAAAAAAA",
          new byte[6],
        },
        new Object[] {
          new Base32Decoder(),
          "AAAAAAAAAAAA",
          new byte[7],
        },
        new Object[] {
          new Base32Decoder(),
          "AAAAAAAAAAAAA",
          new byte[8],
        },
        new Object[] {
          new Base32Decoder(),
          "AAAAAAAAAAAAAAA",
          new byte[9],
        },
        new Object[] {
          new Base32Decoder(),
          "AAAAAAAAAAAAAAAA",
          new byte[10],
        },
        // Multiple of 40 bits
        new Object[] {
          new Base32Decoder(),
          "TQSN7XJ4",
          CodecUtil.hex("9c24dfdd3c"),
        },
        // Final quantum of encoding input is exactly 8 bits
        new Object[] {
          unpadded,
          "43H7CNN2EI",
          CodecUtil.hex("e6cff135ba22"),
        },
        // Final quantum of encoding input is exactly 16 bits
        new Object[] {
          new Base32Decoder(),
          "2NEK2FDJHXDQ====",
          CodecUtil.hex("d348ad14693dc7"),
        },
        // Final quantum of encoding input is exactly 24 bits
        new Object[] {
          new Base32Decoder(),
          "LVVECZIT6F3MU===",
          CodecUtil.hex("5d6a416513f176ca"),
        },
        // Final quantum of encoding input is exactly 32 bits
        new Object[] {
          new Base32Decoder(),
          "QN5Z7HN4PBY4G5Q=",
          CodecUtil.hex("837b9f9dbc7871c376"),
        },
      };
  }


  @DataProvider(name = "invalid-data")
  public Object[][] getInvalidData()
  {
    return
      new Object[][] {
        new Object[] {
          new Base32Decoder(),
          "A",
          "Buffer overflow",
        },
        new Object[] {
          new Base32Decoder(),
          "AAA",
          "Buffer overflow",
        },
        new Object[] {
          new Base32Decoder(),
          "AAAAAA",
          "Buffer overflow",
        },
        new Object[] {
          new Base32Decoder(),
          "a",
          "Invalid character: a",
        },
        new Object[] {
          new Base32Decoder(),
          "ba",
          "Invalid character: b",
        },
        new Object[] {
          new Base32Decoder(),
          "43h7cnn2",
          "Invalid character: h",
        },
        new Object[] {
          new Base32Decoder(),
          "ABABAB-_",
          "Invalid character: -",
        },
        new Object[] {
          new Base32Decoder(),
          "ABABAB_-",
          "Invalid character: _",
        },
        new Object[] {
          new Base32Decoder(),
          "ABAB!!!!",
          "Invalid character: !",
        },
      };
  }


  @Test(dataProvider = "encoded-data")
  public void testDecode(final Base32Decoder decoder, final String data, final byte[] expected)
    throws Exception
  {
    final CharBuffer input = CharBuffer.wrap(data);
    final ByteBuffer output = ByteBuffer.allocate(decoder.outputSize(input.length()));
    decoder.decode(input, output);
    decoder.finalize(output);
    output.flip();
    assertThat(ByteUtil.toArray(output)).isEqualTo(expected);
  }


  @Test(dataProvider = "invalid-data")
  public void testInvalidInput(final Base32Decoder decoder, final String data, final String msg)
  {
    final CharBuffer input = CharBuffer.wrap(data);
    try {
      final ByteBuffer output = ByteBuffer.allocate(decoder.outputSize(input.length()));
      decoder.decode(input, output);
      decoder.finalize(output);
      fail("Expected an exception");
    } catch (Exception e) {
      assertThat(e).isExactlyInstanceOf(EncodingException.class).hasMessage(msg);
    }
  }
}
