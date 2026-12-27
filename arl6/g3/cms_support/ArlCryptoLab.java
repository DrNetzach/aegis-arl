/*
 * Internal, test-only Bouncy Castle adapter for a Python parent.
 * Cipher, key handling, KEM, KDF, wrapping and CMS all use mature BC APIs.
 * No production key store, no files, no streaming of pre-authentication plaintext.
 * IPC is a bounded length-prefixed binary pipe, not an ARL transport format.
 */
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.spec.GCMParameterSpec;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.cms.*;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.*;
import org.bouncycastle.jcajce.spec.ContextParameterSpec;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.OutputAEADEncryptor;

public class ArlCryptoLab {
    static final int MAX = 12 * 1024 * 1024;
    static final ASN1ObjectIdentifier KEM = new ASN1ObjectIdentifier("2.16.840.1.101.3.4.4.2");
    static final ASN1ObjectIdentifier KDF = new ASN1ObjectIdentifier("1.2.840.113549.1.9.16.3.28");
    static final ASN1ObjectIdentifier WRAP = new ASN1ObjectIdentifier("2.16.840.1.101.3.4.1.45");
    static final ASN1ObjectIdentifier GCM = new ASN1ObjectIdentifier("2.16.840.1.101.3.4.1.46");
    static final SecureRandom RANDOM = new SecureRandom();

    static void require(boolean ok) {
        if (!ok) throw new IllegalArgumentException();
    }
    static byte[][] read(DataInputStream in, int... caps) throws IOException {
        byte[][] parts = new byte[caps.length][];
        try {
            for (int i = 0; i < caps.length; i++) {
                int n = in.readInt();
                require(n >= 0 && n <= caps[i]);
                parts[i] = in.readNBytes(n);
                require(parts[i].length == n);
            }
            require(in.read() == -1);
            return parts;
        } catch (IOException | RuntimeException e) {
            clear(parts);
            throw e;
        }
    }
    static void write(DataOutputStream out, byte[]... parts) throws IOException {
        for (byte[] b : parts) {
            require(b.length <= MAX);
            out.writeInt(b.length);
            out.write(b);
        }
        out.flush();
    }
    static void clear(byte[]... parts) {
        if (parts != null)
            for (byte[] b : parts) if (b != null) java.util.Arrays.fill(b, (byte)0);
    }
    static void destroy(PrivateKey secret) {
        // BC's destruction contracts differ by key class. No universal zeroization claim.
        if (secret != null) {
            try { secret.destroy(); } catch (Exception ignored) {}
        }
    }
    static boolean same(byte[] a, byte[] b) {
        return MessageDigest.isEqual(a, b);
    }
    static byte[] bytes(String ascii) {
        return ascii.getBytes(StandardCharsets.US_ASCII);
    }
    static void ctx(byte[] c) {
        require(same(c, bytes("ARL.release.1")) || same(c, bytes("ARL.envelope.1"))
                || same(c, bytes("ARL.trust.1")));
    }
    static KeyPair generate(String algorithm) throws GeneralSecurityException {
        if (algorithm.equals("ML-DSA-65")) {
            KeyPairGenerator g = KeyPairGenerator.getInstance("ML-DSA", "BC");
            g.initialize(MLDSAParameterSpec.ml_dsa_65, RANDOM);
            return g.generateKeyPair();
        }
        require(algorithm.equals("ML-KEM-768"));
        KeyPairGenerator g = KeyPairGenerator.getInstance("ML-KEM", "BC");
        g.initialize(MLKEMParameterSpec.ml_kem_768, RANDOM);
        return g.generateKeyPair();
    }
    static PublicKey pub(String family, byte[] der) throws GeneralSecurityException {
        return KeyFactory.getInstance(family, "BC").generatePublic(new X509EncodedKeySpec(der));
    }
    static PrivateKey priv(String family, byte[] der) throws GeneralSecurityException {
        return KeyFactory.getInstance(family, "BC").generatePrivate(new PKCS8EncodedKeySpec(der));
    }
    static void kid(PublicKey publicKey, byte[] expected) throws Exception {
        SubjectPublicKeyInfo spi = SubjectPublicKeyInfo.getInstance(publicKey.getEncoded());
        require(spi.getAlgorithm().getAlgorithm().equals(KEM));
        require(spi.getAlgorithm().getParameters() == null);
        byte[] raw = spi.getPublicKeyData().getOctets();
        require(raw.length == 1184 && expected.length == 32);
        require(same(MessageDigest.getInstance("SHA-256").digest(raw), expected));
    }
    static byte[] sign(PrivateKey key, byte[] message, byte[] context) throws GeneralSecurityException {
        ctx(context);
        Signature s = Signature.getInstance("ML-DSA-65", "BC");
        s.initSign(key, RANDOM);
        s.setParameter(new ContextParameterSpec(context));
        s.update(message);
        byte[] result = s.sign();
        require(result.length == 3309);
        return result;
    }
    static boolean verify(PublicKey key, byte[] sig, byte[] message, byte[] context) throws GeneralSecurityException {
        require(sig.length == 3309);
        ctx(context);
        Signature s = Signature.getInstance("ML-DSA-65", "BC");
        s.initVerify(key);
        s.setParameter(new ContextParameterSpec(context));
        s.update(message);
        return s.verify(sig);
    }
    static byte[] protect(PublicKey key, byte[] message, byte[] recipient) throws Exception {
        kid(key, recipient);
        CMSAuthEnvelopedDataGenerator generator = new CMSAuthEnvelopedDataGenerator();
        generator.setEncoding(ASN1Encoding.DER);
        generator.setAuthenticatedAttributeGenerator(null);
        generator.setUnauthenticatedAttributeGenerator(null);
        JceKEMRecipientInfoGenerator ri = new JceKEMRecipientInfoGenerator(recipient, key, WRAP)
            .setKDF(new AlgorithmIdentifier(KDF)).setProvider("BC").setSecureRandom(RANDOM);
        generator.addRecipientInfoGenerator(ri);
        byte[] nonce = new byte[12];
        RANDOM.nextBytes(nonce);
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("GCM", "BC");
        parameters.init(new GCMParameterSpec(128, nonce));
        OutputAEADEncryptor encryptor = (OutputAEADEncryptor) new JceCMSContentEncryptorBuilder(GCM)
            .setEnableSha256HKdf(false).setAlgorithmParameters(parameters)
            .setProvider("BC").setSecureRandom(RANDOM).build();
        CMSAuthEnvelopedData enveloped = generator.generate(new CMSProcessableByteArray(message), encryptor);
        return enveloped.toASN1Structure().getEncoded(ASN1Encoding.DER);
    }
    static byte[] unprotect(PrivateKey secret, byte[] der, byte[] recipient) throws Exception {
        require(recipient.length == 32);
        // Python's exact P3 grammar has already rejected non-profile DER.
        CMSAuthEnvelopedData a = new CMSAuthEnvelopedData(der);
        RecipientInformation ri = a.getRecipientInfos().get(new KEMRecipientId(recipient));
        require(ri != null && a.getRecipientInfos().size() == 1);
        JceKEMEnvelopedRecipient r = new JceKEMEnvelopedRecipient(secret);
        r.setProvider("BC");
        r.setKeySizeValidation(true);
        r.setMinimumTagSize(128);
        return ri.getContent(r);  // fully authenticate before returning any bytes.
    }
    public static void main(String[] args) {
        byte[][] input = null;
        PrivateKey secret = null;
        byte[] output = null;
        int status = 4;
        try {
            Security.addProvider(new BouncyCastleProvider());
            require(Security.getProvider("BC").getVersionStr().equals("1.87"));
            require(Runtime.version().feature() >= 21);
            require(args.length == 1);
            DataInputStream in = new DataInputStream(new BufferedInputStream(System.in));
            DataOutputStream out = new DataOutputStream(new BufferedOutputStream(System.out));
            switch (args[0]) {
                case "version" -> {
                    input = read(in);
                    write(out, bytes("BC/1.87"));
                }
                case "gen" -> {
                    input = read(in, 16);
                    KeyPair pair = generate(new String(input[0], StandardCharsets.US_ASCII));
                    secret = pair.getPrivate();
                    output = secret.getEncoded().clone(); // own this buffer; never wipe provider cache.
                    require(output.length <= 16384);
                    write(out, output, pair.getPublic().getEncoded());
                }
                case "sign" -> {
                    input = read(in, 16384, MAX, 32);
                    secret = priv("ML-DSA", input[0]);
                    output = sign(secret, input[1], input[2]);
                    write(out, output);
                }
                case "verify" -> {
                    input = read(in, 4096, 3309, MAX, 32);
                    boolean result = verify(pub("ML-DSA", input[0]), input[1], input[2], input[3]);
                    write(out, new byte[]{(byte)(result ? 1 : 0)});
                }
                case "protect" -> {
                    input = read(in, 4096, MAX, 32);
                    output = protect(pub("ML-KEM", input[0]), input[1], input[2]);
                    write(out, output);
                }
                case "unprotect" -> {
                    input = read(in, 16384, MAX, 32);
                    secret = priv("ML-KEM", input[0]);
                    output = unprotect(secret, input[1], input[2]);
                    write(out, output);
                }
                default -> throw new IllegalArgumentException();
            }
            status = 0;
        } catch (Exception ignored) {
            // Fixed failure. Do not emit errors, keys, ciphertexts or plaintext.
        } finally {
            clear(input);
            clear(output);
            destroy(secret);
        }
        System.exit(status);
    }
}
