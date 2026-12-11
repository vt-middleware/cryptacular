/* See LICENSE for licensing and NOTICE for copyright. */
package org.cryptacular.util;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import org.cryptacular.FailListener;
import org.cryptacular.StreamException;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Listeners;
import org.testng.annotations.Test;
import static org.assertj.core.api.Assertions.*;

/** @author  Middleware Services */
@Listeners(FailListener.class)
public class ByteUtilTest
{
  @DataProvider(name = "integers")
  public Object[][] getIntegers()
  {
    return
      new Object[][] {
        new Object[] {64},
        new Object[] {-89},
        new Object[] {255},
        new Object[] {256},
        new Object[] {210983498},
        new Object[] {-417234198},
      };
  }

  @DataProvider(name = "longs")
  public Object[][] getLongs()
  {
    return new Object[][] {
      new Object[] {128},
      new Object[] {110374187198L},
      new Object[] {-8987189751341L},
    };
  }

  @Test(dataProvider = "integers")
  public void testIntToBytesAndBack(final int value)
    throws Exception
  {
    final byte[] bytes = new byte[4];
    ByteUtil.toBytes(value, bytes, 0);
    assertThat(ByteUtil.toInt(bytes)).isEqualTo(value);
  }

  @Test(dataProvider = "longs")
  public void testLongToBytesAndBack(final long value)
    throws Exception
  {
    final byte[] bytes = new byte[8];
    ByteUtil.toBytes(value, bytes, 0);
    assertThat(ByteUtil.toLong(bytes)).isEqualTo(value);
  }

  @Test(dataProvider = "integers")
  public void testReadInt(final int value)
    throws Exception
  {
    assertThat(ByteUtil.readInt(new ByteArrayInputStream(ByteBuffer.allocate(Integer.BYTES).putInt(value).array())))
      .isEqualTo(value);
  }

  @Test(dataProvider = "longs")
  public void testReadLong(final long value)
    throws Exception
  {
    assertThat(ByteUtil.readLong(new ByteArrayInputStream(ByteBuffer.allocate(Long.BYTES).putLong(value).array())))
      .isEqualTo(value);
  }

  @Test
  public void testReadIntError()
  {
    final SecureRandom r = new SecureRandom();
    for (int i = 0; i < 3; i++) {
      try {
        final byte[] b = new byte[i];
        r.nextBytes(b);
        ByteUtil.readInt(new ByteArrayInputStream(b));
        fail("Expected an exception");
      } catch (Exception e) {
        assertThat(e).isExactlyInstanceOf(StreamException.class).hasMessage("IO error");
        assertThat(e.getCause()).isExactlyInstanceOf(IOException.class).hasMessage("Input did not contain 4 bytes");
      }
    }
  }

  @Test
  public void testReadLongError()
  {
    final SecureRandom r = new SecureRandom();
    for (int i = 0; i < 7; i++) {
      try {
        final byte[] b = new byte[i];
        r.nextBytes(b);
        ByteUtil.readLong(new ByteArrayInputStream(b));
        fail("Expected an exception");
      } catch (Exception e) {
        assertThat(e).isExactlyInstanceOf(StreamException.class).hasMessage("IO error");
        assertThat(e.getCause()).isExactlyInstanceOf(IOException.class).hasMessage("Input did not contain 8 bytes");
      }
    }
  }
}
