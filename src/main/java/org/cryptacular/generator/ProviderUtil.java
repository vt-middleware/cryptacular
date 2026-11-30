/* See LICENSE for licensing and NOTICE for copyright. */
package org.cryptacular.generator;

import java.security.Provider;
import org.cryptacular.AbstractProviderUtil;

/**
 * Loads a bouncy castle security provider once and makes it available.
 *
 * @author  Middleware Services
 */
final class ProviderUtil extends AbstractProviderUtil
{


  /** Default constructor. */
  private ProviderUtil() {}


  /**
   * Returns either the bouncy castle provider or the FIPS provider.
   *
   * @return  security provider
   */
  static Provider securityProvider()
  {
    return SECURITY_PROVIDER;
  }
}
