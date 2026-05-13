import javax.crypto.Cipher;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Scanner;

public class RsaTool {

    static class KeyPairData {
        String privateKey;
        String publicKey;
    }

    static Map<String, KeyPairData> keyStore = new HashMap<>();

    static {
        // --- keyPairData ---
        KeyPairData keyPairData = new KeyPairData();
        keyPairData.publicKey ="your public key";
        keyPairData.privateKey ="your private key";
        keyStore.put("keyPairData", keyPairData);

    }

    public static PrivateKey loadPrivateKey(String key) throws Exception {
        key = key.replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s", "");
        byte[] decoded = Base64.getDecoder().decode(key);
        return KeyFactory.getInstance("RSA")
                .generatePrivate(new PKCS8EncodedKeySpec(decoded));
    }

    public static PublicKey loadPublicKey(String key) throws Exception {
        key = key.replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");
        byte[] decoded = Base64.getDecoder().decode(key);
        return KeyFactory.getInstance("RSA")
                .generatePublic(new X509EncodedKeySpec(decoded));
    }

    public static String decrypt(String token, PrivateKey key) throws Exception {
        byte[] data = Base64.getDecoder().decode(token);
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.DECRYPT_MODE, key);
        return new String(cipher.doFinal(data), StandardCharsets.UTF_8);
    }

    public static String encrypt(String text, PublicKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] result = cipher.doFinal(text.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(result);
    }

    public static void main(String[] args) {
        Scanner sc = new Scanner(System.in);

        System.out.println("=== RSA Encryption Decryption Tool ===");

        // Select machineCode by number
        System.out.println("\nAvailable MachineCodes:");
        List<String> keys = new ArrayList<>(keyStore.keySet());
        for (int i = 0; i < keys.size(); i++) {
            System.out.println(" [" + (i + 1) + "] " + keys.get(i));
        }

        System.out.print("Select MachineCode (enter number): ");
        int choice;
        try {
            choice = Integer.parseInt(sc.nextLine().trim());
        } catch (NumberFormatException e) {
            System.out.println("ERROR: Please enter a valid number");
            return;
        }

        if (choice < 1 || choice > keys.size()) {
            System.out.println("ERROR: Number out of range");
            return;
        }

        String machineCode = keys.get(choice - 1);
        System.out.println("Selected: " + machineCode);

        try {
            KeyPairData data = keyStore.get(machineCode);

            PrivateKey privateKey = loadPrivateKey(data.privateKey);
            PublicKey publicKey = loadPublicKey(data.publicKey);

            System.out.print("Paste token (Base64 encrypted data): ");
            String token = sc.nextLine();

            if (token == null || token.isEmpty()) {
                System.out.println("ERROR: Token cannot be empty");
                return;
            }

            System.out.print("Enter PIN to append: ");
            String pin = sc.nextLine();

            if (pin == null || pin.isEmpty()) {
                System.out.println("ERROR: PIN cannot be empty");
                return;
            }

            // Step 1: decrypt
            String plain = decrypt(token, privateKey);
            System.out.println("Decrypted original: " + plain);

            // Step 2: combine
            String combined = plain + "|" + pin;
            System.out.println("Combined string: " + combined);

            // Step 3: encrypt
            String result = encrypt(combined, publicKey);

            System.out.println("\n==== FINAL ENCRYPTED RESULT ====");
            System.out.println(result);
            System.out.println("================================");

        } catch (Exception e) {
            System.out.println("ERROR: " + e.getMessage());
            System.out.println("Check your token, padding, or key.");
        }
    }
}