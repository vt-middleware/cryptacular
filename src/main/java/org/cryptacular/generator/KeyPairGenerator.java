/* See LICENSE for licensing and NOTICE for copyright. */
package org.cryptacular.generator;

import java.io.IOException;
import java.security.AlgorithmParameters;
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyPair;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.ECParameterSpec;
import java.security.spec.InvalidParameterSpecException;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.cryptacular.CryptUtil;

/**
 * Static factory that generates various types of asymmetric key pairs.
 *
 * @author  Middleware Services
 */
public final class KeyPairGenerator
{

  /** Private constructor of static factory. */
  private KeyPairGenerator() {}


  /**
   * Generates a DSA key pair.
   *
   * @param  random  Random source required for key generation.
   * @param  bitLength  Desired key size in bits.
   *
   * @return  DSA key pair of desired size.
   */
  public static KeyPair generateDSA(final SecureRandom random, final int bitLength)
  {
    CryptUtil.assertNotNullArg(random, "Secure random cannot be null");
    if (bitLength < 1) {
      throw new IllegalArgumentException("Bit length must be positive");
    }
    try {
      final java.security.KeyPairGenerator generator = java.security.KeyPairGenerator.getInstance(
        "DSA", ProviderUtil.securityProvider());
      generator.initialize(bitLength, random);
      return generator.generateKeyPair();
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("DSA algorithm not available", e);
    }
  }


  /**
   * Generates an RSA key pair.
   *
   * @param  random  Random source required for key generation.
   * @param  bitLength  Desired key size in bits.
   *
   * @return  RSA key pair of desired size.
   */
  public static KeyPair generateRSA(final SecureRandom random, final int bitLength)
  {
    CryptUtil.assertNotNullArg(random, "Secure random cannot be null");
    if (bitLength < 1) {
      throw new IllegalArgumentException("Bit length must be positive");
    }
    try {
      final java.security.KeyPairGenerator generator = java.security.KeyPairGenerator.getInstance(
        "RSA", ProviderUtil.securityProvider());
      generator.initialize(bitLength, random);
      return generator.generateKeyPair();
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("RSA algorithm not available", e);
    }
  }


  /**
   * Generates an EC key pair.
   *
   * @param  random  Random source required for key generation.
   * @param  bitLength  Desired key size in bits.
   *
   * @return  EC key pair of desired size.
   */
  public static KeyPair generateEC(final SecureRandom random, final int bitLength)
  {
    CryptUtil.assertNotNullArg(random, "Secure random cannot be null");
    if (bitLength < 1) {
      throw new IllegalArgumentException("Bit length must be positive");
    }
    try {
      final java.security.KeyPairGenerator generator = java.security.KeyPairGenerator.getInstance(
        "EC", ProviderUtil.securityProvider());
      generator.initialize(bitLength, random);
      return generator.generateKeyPair();
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("EC algorithm not available", e);
    }
  }


  /**
   * Generates an EC key pair.
   *
   * @param  random  Random source required for key generation.
   * @param  namedCurve  Well-known elliptic curve name that includes domain parameters including key size.
   *
   * @return  EC key pair according to named curve.
   */
  public static KeyPair generateEC(final SecureRandom random, final String namedCurve)
  {
    CryptUtil.assertNotNullArg(random, "Secure random cannot be null");
    CryptUtil.assertNotNullArg(namedCurve, "Named curve cannot be null");
    final X9ECParameters x9Params = ECNamedCurveTable.getByName(namedCurve);
    if (x9Params == null) {
      throw new IllegalArgumentException("Invalid EC curve " + namedCurve);
    }
    try {
      final java.security.KeyPairGenerator generator = java.security.KeyPairGenerator.getInstance(
        "EC", ProviderUtil.securityProvider());
      final AlgorithmParameters algParams = AlgorithmParameters.getInstance("EC", ProviderUtil.securityProvider());
      algParams.init(x9Params.getEncoded());
      generator.initialize(algParams.getParameterSpec(ECParameterSpec.class), random);
      return generator.generateKeyPair();
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("EC algorithm not available", e);
    } catch (InvalidAlgorithmParameterException | InvalidParameterSpecException e) {
      throw new IllegalArgumentException("Invalid EC curve " + namedCurve, e);
    } catch (IOException e) {
      throw new IllegalStateException("EC algorithm encoding error", e);
    }
  }
}
