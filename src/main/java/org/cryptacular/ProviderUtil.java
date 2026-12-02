/* See LICENSE for licensing and NOTICE for copyright. */
package org.cryptacular;

import java.security.AlgorithmParameters;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/**
 * Provides utility methods for components that require a security provider. By default,
 * org.bouncycastle.jce.provider.BouncyCastleProvider is used. If a system property of org.cryptacular.securityProvider
 * is set to 'BCFIPS', the org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider will be used.
 *
 * @author  Middleware Services
 */
public final class ProviderUtil
{

  /** Bouncy castle security provider. */
  private static final Provider SECURITY_PROVIDER;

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


  /** Default constructor. */
  private ProviderUtil() {}


  /**
   * Returns a new {@link KeyPairGenerator} configured with a security provider for the supplied algorithm.
   *
   * @param algorithm to generate key pair
   *
   * @return key pair generator
   *
   * @throws NoSuchAlgorithmException if the supplied algorithm cannot be found
   */
  public static KeyPairGenerator newKeyPairGenerator(final String algorithm)
    throws NoSuchAlgorithmException
  {
    return KeyPairGenerator.getInstance(algorithm, SECURITY_PROVIDER);
  }


  /**
   * Returns a new {@link AlgorithmParameters} configured with a security provider for the supplied algorithm.
   *
   * @param algorithm to generate parameters
   *
   * @return algorithm parameters
   *
   * @throws NoSuchAlgorithmException if the supplied algorithm cannot be found
   */
  public static AlgorithmParameters newAlgorithmParameters(final String algorithm)
    throws NoSuchAlgorithmException
  {
    return AlgorithmParameters.getInstance(algorithm, SECURITY_PROVIDER);
  }


  /**
   * Returns a new {@link JcaContentSignerBuilder} configured with a security provider for the supplied algorithm.
   *
   * @param algorithm for content signer builder
   *
   * @return JCA content signer builder
   */
  public static JcaContentSignerBuilder newJcaContentSignerBuilder(final String algorithm)
  {
    return new JcaContentSignerBuilder(algorithm).setProvider(SECURITY_PROVIDER);
  }


  /**
   * Returns a new {@link JcaX509CertificateConverter} configured with a security provider.
   *
   * @return JCA X509 certificate converter
   */
  public static JcaX509CertificateConverter newJcaX509CertificateConverter()
  {
    return new JcaX509CertificateConverter().setProvider(SECURITY_PROVIDER);
  }
}
