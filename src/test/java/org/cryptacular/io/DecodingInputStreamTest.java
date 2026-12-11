/* See LICENSE for licensing and NOTICE for copyright. */
package org.cryptacular.io;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import org.bouncycastle.util.io.Streams;
import org.cryptacular.FailListener;
import org.cryptacular.codec.Base32Decoder;
import org.cryptacular.codec.Base64Decoder;
import org.cryptacular.codec.Decoder;
import org.cryptacular.codec.HexDecoder;
import org.cryptacular.util.ByteUtil;
import org.cryptacular.util.CodecUtil;
import org.cryptacular.util.StreamUtil;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Listeners;
import org.testng.annotations.Test;
import static org.assertj.core.api.Assertions.*;

/**
 * Unit test for {@link DecodingInputStream} class.
 *
 * @author  Middleware Services
 */
@Listeners(FailListener.class)
public class DecodingInputStreamTest
{
  @DataProvider(name = "plaintext-files")
  public Object[][] getPlaintextFiles()
  {
    return
      new Object[][] {
        new Object[] {"src/test/resources/plaintexts/lorem-1200.txt"},
        new Object[] {"src/test/resources/plaintexts/lorem-5000.txt"},
      };
  }

  @DataProvider(name = "read-bytes")
  public Object[][] readBytes()
  {
    return
      new Object[][] {
        new Object[] {
          CodecUtil.b64("abcdefghijklmnopqrstuvwxyz".getBytes(StandardCharsets.UTF_8)).getBytes(StandardCharsets.UTF_8),
          new Base64Decoder(),
          new byte[8],
          6,
          new byte[] {0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x00, 0x00, },
        },
        new Object[] {
          CodecUtil.b32("abcdefghijklmnopqrstuvwxyz".getBytes(StandardCharsets.UTF_8)).getBytes(StandardCharsets.UTF_8),
          new Base32Decoder(),
          new byte[8],
          5,
          new byte[] {0x61, 0x62, 0x63, 0x64, 0x65, 0x00, 0x00, 0x00, },
        },
        new Object[] {
          CodecUtil.hex("abcdefghijklmnopqrstuvwxyz".getBytes(StandardCharsets.UTF_8)).getBytes(StandardCharsets.UTF_8),
          new HexDecoder(),
          new byte[8],
          4,
          new byte[] {0x61, 0x62, 0x63, 0x64, 0x00, 0x00, 0x00, 0x00, },
        },
      };
  }

  @DataProvider(name = "read-zero-bytes")
  public Object[][] readZeroBytes()
  {
    return
      new Object[][] {
        new Object[] {" ".getBytes(StandardCharsets.US_ASCII), new Base64Decoder()},
        new Object[] {"  ".getBytes(StandardCharsets.US_ASCII), new Base64Decoder()},
        new Object[] {"   ".getBytes(StandardCharsets.US_ASCII), new Base64Decoder()},
        new Object[] {"    ".getBytes(StandardCharsets.US_ASCII), new Base64Decoder()},
        new Object[] {"\n".getBytes(StandardCharsets.US_ASCII), new Base64Decoder()},
        new Object[] {"\n\n".getBytes(StandardCharsets.US_ASCII), new Base64Decoder()},
        new Object[] {"\n\n\n".getBytes(StandardCharsets.US_ASCII), new Base64Decoder()},
        new Object[] {"\n\n\n\n".getBytes(StandardCharsets.US_ASCII), new Base64Decoder()},
        new Object[] {"=".getBytes(StandardCharsets.US_ASCII), new Base64Decoder()},
        new Object[] {"==".getBytes(StandardCharsets.US_ASCII), new Base64Decoder()},
        new Object[] {"===".getBytes(StandardCharsets.US_ASCII), new Base64Decoder()},
        new Object[] {"====".getBytes(StandardCharsets.US_ASCII), new Base64Decoder()},
        new Object[] {"\n\n\n\n    ====".getBytes(StandardCharsets.US_ASCII), new Base64Decoder()},

        new Object[] {" ".getBytes(StandardCharsets.US_ASCII), new Base32Decoder()},
        new Object[] {"  ".getBytes(StandardCharsets.US_ASCII), new Base32Decoder()},
        new Object[] {"   ".getBytes(StandardCharsets.US_ASCII), new Base32Decoder()},
        new Object[] {"    ".getBytes(StandardCharsets.US_ASCII), new Base32Decoder()},
        new Object[] {"\n".getBytes(StandardCharsets.US_ASCII), new Base32Decoder()},
        new Object[] {"\n\n".getBytes(StandardCharsets.US_ASCII), new Base32Decoder()},
        new Object[] {"\n\n\n".getBytes(StandardCharsets.US_ASCII), new Base32Decoder()},
        new Object[] {"\n\n\n\n".getBytes(StandardCharsets.US_ASCII), new Base32Decoder()},
        new Object[] {"=".getBytes(StandardCharsets.US_ASCII), new Base32Decoder()},
        new Object[] {"==".getBytes(StandardCharsets.US_ASCII), new Base32Decoder()},
        new Object[] {"===".getBytes(StandardCharsets.US_ASCII), new Base32Decoder()},
        new Object[] {"====".getBytes(StandardCharsets.US_ASCII), new Base32Decoder()},
        new Object[] {"\n\n\n\n    ====".getBytes(StandardCharsets.US_ASCII), new Base32Decoder()},

        new Object[] {" ".getBytes(StandardCharsets.US_ASCII), new HexDecoder()},
        new Object[] {"  ".getBytes(StandardCharsets.US_ASCII), new HexDecoder()},
        new Object[] {"   ".getBytes(StandardCharsets.US_ASCII), new HexDecoder()},
        new Object[] {"    ".getBytes(StandardCharsets.US_ASCII), new HexDecoder()},
        new Object[] {"\n".getBytes(StandardCharsets.US_ASCII), new HexDecoder()},
        new Object[] {"\n\n".getBytes(StandardCharsets.US_ASCII), new HexDecoder()},
        new Object[] {"\n\n\n".getBytes(StandardCharsets.US_ASCII), new HexDecoder()},
        new Object[] {"\n\n\n\n".getBytes(StandardCharsets.US_ASCII), new HexDecoder()},
        new Object[] {":".getBytes(StandardCharsets.US_ASCII), new HexDecoder()},
        new Object[] {"::".getBytes(StandardCharsets.US_ASCII), new HexDecoder()},
        new Object[] {":::".getBytes(StandardCharsets.US_ASCII), new HexDecoder()},
        new Object[] {"::::".getBytes(StandardCharsets.US_ASCII), new HexDecoder()},
        new Object[] {"\n\n\n\n    ::::".getBytes(StandardCharsets.US_ASCII), new HexDecoder()},
      };
  }

  @Test(dataProvider = "plaintext-files")
  public void testDecode(final String path)
    throws Exception
  {
    final String expected = StreamUtil.readAll(StreamUtil.makeReader(new File(path)));
    final File file = new File(path + ".b64");
    final DecodingInputStream input = DecodingInputStream.base64(StreamUtil.makeStream(file));
    final ByteArrayOutputStream output = new ByteArrayOutputStream(expected.length());
    try {
      Streams.pipeAll(input, output);
    } finally {
      StreamUtil.closeStream(input);
      StreamUtil.closeStream(output);
    }
    assertThat(ByteUtil.toString(output.toByteArray())).isEqualTo(expected);
  }

  @Test
  public void testReadOneByte()
    throws Exception
  {
    final DecodingInputStream input = new DecodingInputStream(
      new ByteArrayInputStream(new byte[] {0x00}), new Base64Decoder());
    try {
      input.read();
      fail("Expected an exception");
    } catch (Exception e) {
      assertThat(e).isExactlyInstanceOf(UnsupportedOperationException.class);
    }
  }

  @Test(dataProvider = "read-bytes")
  public void testReadBytes(
    final byte[] encoded, final Decoder decoder, final byte[] buffer, final int length, final byte[] expected)
    throws Exception
  {
    final DecodingInputStream input = new DecodingInputStream(new ByteArrayInputStream(encoded), decoder);
    try {
      assertThat(input.read(buffer)).isEqualTo(length);
      assertThat(buffer).isEqualTo(expected);
    } finally {
      StreamUtil.closeStream(input);
    }
  }

  @Test(dataProvider = "read-zero-bytes")
  public void testReadZeroBytes(final byte[] encoded, final Decoder decoder)
    throws Exception
  {
    final DecodingInputStream input = new DecodingInputStream(new ByteArrayInputStream(encoded), decoder);
    assertThat(input.read(new byte[128])).isEqualTo(0);
  }
}
