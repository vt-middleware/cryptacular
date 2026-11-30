/* See LICENSE for licensing and NOTICE for copyright. */
package org.cryptacular;

import java.security.Provider;

/**
 * Loads a bouncy castle security provider once and makes it available.
 *
 * @author  Middleware Services
 */
public abstract class AbstractProviderUtil
{

  /** Bouncy castle security provider. */
  protected static final Provider SECURITY_PROVIDER;

  /** Bouncy castle security provider name. */
  private static final String SECURITY_PROVIDER_NAME = System.getProperty("org.cryptacular.securityProvider", "BC");

  /** Fully qualified class name for BC provider. */
  private static final String BC_PROVIDER_CLASS = "org.bouncycastle.jce.provider.BouncyCastleProvider";

  /** Fully qualified class name for BCFIPS provider. */
  private static final String BCFIPS_PROVIDER_CLASS = "org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider";

  static {
    switch (SECURITY_PROVIDER_NAME) {
      case "BC":
        try {
          SECURITY_PROVIDER = (Provider) Class.forName(BC_PROVIDER_CLASS).getDeclaredConstructor().newInstance();
        } catch (Exception e) {
          throw new IllegalStateException("Could not load bouncy castle provider class: " + BC_PROVIDER_CLASS, e);
        }
        break;
      case "BCFIPS":
        try {
          SECURITY_PROVIDER = (Provider) Class.forName(BCFIPS_PROVIDER_CLASS).getDeclaredConstructor().newInstance();
        } catch (Exception e) {
          throw new IllegalStateException("Could not load bouncy castle provider class: " + BCFIPS_PROVIDER_CLASS, e);
        }
        break;
      default:
        throw new IllegalStateException("Unknown security provider name: " + SECURITY_PROVIDER_NAME);
    }
  }
}
