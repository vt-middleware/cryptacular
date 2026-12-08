/* See LICENSE for licensing and NOTICE for copyright. */
package org.cryptacular.codec;

import java.io.File;
import java.io.Reader;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import org.cryptacular.EncodingException;
import org.cryptacular.FailListener;
import org.cryptacular.util.ByteUtil;
import org.cryptacular.util.CodecUtil;
import org.cryptacular.util.HashUtil;
import org.cryptacular.util.StreamUtil;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Listeners;
import org.testng.annotations.Test;
import static org.assertj.core.api.Assertions.*;

/**
 * Unit test for {@link Base64Decoder} class.
 *
 * @author  Middleware Services
 */
@Listeners(FailListener.class)
public class Base64DecoderTest
{

  @DataProvider(name = "encoded-data")
  public Object[][] getEncodedData()
  {
    return
      new Object[][] {
        new Object[] {
          new Base64Decoder(),
          "",
          new byte[0],
        },
        new Object[] {
          new Base64Decoder(),
          "AA",
          new byte[1],
        },
        new Object[] {
          new Base64Decoder(),
          "AAA",
          new byte[2],
        },
        new Object[] {
          new Base64Decoder(),
          "AAAA",
          new byte[3],
        },
        new Object[] {
          new Base64Decoder(),
          "AAAAAA",
          new byte[4],
        },
        new Object[] {
          new Base64Decoder(),
          "AAAAAAA",
          new byte[5],
        },
        new Object[] {
          new Base64Decoder(),
          "AAAAAAAA",
          new byte[6],
        },
        new Object[] {
          new Base64Decoder(),
          "AAAAAAAAAA",
          new byte[7],
        },
        new Object[] {
          new Base64Decoder(),
          "AAAAAAAAAAA",
          new byte[8],
        },
        new Object[] {
          new Base64Decoder(),
          "AAAAAAAAAAAA",
          new byte[9],
        },
        new Object[] {
          new Base64Decoder(),
          "AAAAAAAAAAAAAA",
          new byte[10],
        },
        new Object[] {
          new Base64Decoder(),
          "QWJsZSB3YXMgSSBlcmUgSSBzYXcgZWxiYQ==",
          ByteUtil.toBytes("Able was I ere I saw elba"),
        },
        new Object[] {
          new Base64Decoder(),
          "QWJsZSB3YXMgSSBlcmUgSSBzYXcgZWxiYS4=",
          ByteUtil.toBytes("Able was I ere I saw elba."),
        },
        new Object[] {
          new Base64Decoder(),
          "safx/LW8+SsSy/o3PmCNy4VEm5s=",
          HashUtil.sha1(ByteUtil.toBytes("t3stUs3r01")),
        },
        new Object[] {
          new Base64Decoder.Builder().setUrlSafe(true).build(),
          "safx_LW8-SsSy_o3PmCNy4VEm5s=",
          HashUtil.sha1(ByteUtil.toBytes("t3stUs3r01")),
        },
        new Object[] {
          new Base64Decoder.Builder().setUrlSafe(true).setPadding(false).build(),
          "FPu_A9l-",
          CodecUtil.hex("14FBBF03D97E"),
        },
        new Object[] {
          new Base64Decoder.Builder().setUrlSafe(true).setPadding(false).build(),
          "FPu_A9k",
          CodecUtil.hex("14FBBF03D9"),
        },
      };
  }


  @DataProvider(name = "plaintext-files")
  public Object[][] getPlaintextFiles()
  {
    return
      new Object[][] {
        new Object[] {"src/test/resources/plaintexts/lorem-1190.txt"},
        new Object[] {"src/test/resources/plaintexts/lorem-1200.txt"},
        new Object[] {"src/test/resources/plaintexts/lorem-5000.txt"},
      };
  }


  @DataProvider(name = "invalid-data")
  public Object[][] getInvalidData()
  {
    return
      new Object[][] {
        new Object[] {
          new Base64Decoder(),
          "A",
          "Buffer overflow",
        },
        new Object[] {
          new Base64Decoder(),
          "AAAAA",
          "Buffer overflow",
        },
        new Object[] {
          new Base64Decoder(),
          "AAAAAAAAA",
          "Buffer overflow",
        },
        new Object[] {
          new Base64Decoder(),
          "ABabAB-_",
          "Invalid character: -",
        },
        new Object[] {
          new Base64Decoder(),
          "ABabAB_-",
          "Invalid character: _",
        },
        new Object[] {
          new Base64Decoder(true),
          "ABabAB/+",
          "Invalid character: /",
        },
        new Object[] {
          new Base64Decoder(true),
          "ABabAB+/",
          "Invalid character: +",
        },
        new Object[] {
          new Base64Decoder(),
          "ABAB!!",
          "Invalid character: !",
        },
      };
  }


  @Test(dataProvider = "encoded-data")
  public void testDecode(final Base64Decoder decoder, final String data, final byte[] expected)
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
  public void testInvalidInput(final Base64Decoder decoder, final String data, final String msg)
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


  @Test(dataProvider = "plaintext-files")
  public void testDecodeFile(final String path)
    throws Exception
  {
    final String expected = StreamUtil.readAll(StreamUtil.makeReader(new File(path)));
    final File file = new File(path + ".b64");
    final StringBuilder actual = new StringBuilder(expected.length());
    final Reader reader = StreamUtil.makeReader(file);
    final Base64Decoder decoder = new Base64Decoder();
    try {
      final CharBuffer bufIn = CharBuffer.allocate(1024);
      final ByteBuffer bufOut = ByteBuffer.allocate(decoder.outputSize(bufIn.capacity()));
      while (reader.read(bufIn) > 0) {
        bufIn.flip();
        decoder.decode(bufIn, bufOut);
        bufOut.flip();
        actual.append(ByteUtil.toCharBuffer(bufOut));
        bufOut.clear();
        bufIn.clear();
      }
      decoder.finalize(bufOut);
      bufOut.flip();
      actual.append(ByteUtil.toCharBuffer(bufOut));
    } finally {
      StreamUtil.closeReader(reader);
    }
    assertThat(actual.toString()).isEqualTo(expected);
  }
}
