package com.cloudvault.app

import com.cloudvault.app.crypto.ProtocolV2
import com.cloudvault.app.crypto.VaultCrypto
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.File

/** Step 2 of the JS <-> Kotlin check: opens the browser's request and answers it like the phone does. */
class InteropTest {
    private val dir = listOf(File("../../crypto-spec/interop"), File("../crypto-spec/interop")).first { File(it, "fixture.json").exists() }

    @Test
    fun phoneOpensBrowserRequestAndAnswers() {
        val fx = JSONObject(File(dir, "fixture.json").readText())
        val phone = fx.getJSONObject("phone")
        val sign = VaultCrypto.importEcPrivatePkcs8(VaultCrypto.fromB64u(fx.getString("phoneSignPkcs8")))
        val ecdh = VaultCrypto.importEcPrivatePkcs8(VaultCrypto.fromB64u(fx.getString("phoneEcdhPkcs8")))
        val agree = { pub: java.security.PublicKey -> VaultCrypto.deriveEcdhSharedSecret(ecdh, pub) }

        // tampering is refused
        assertThrows(SecurityException::class.java) {
            ProtocolV2.openRequest(fx.getString("body"), "A".repeat(43), phone.getString("id"), fx.getString("browserSignPub"), agree)
        }
        val req = ProtocolV2.openRequest(fx.getString("body"), fx.getString("hash"), phone.getString("id"), fx.getString("browserSignPub"), agree)
        assertEquals(fx.getJSONObject("payload").toString(), req.payload.toString())
        assertEquals("fill", req.kind)
        assertEquals(ProtocolV2.deviceIdOf(phone.getString("signPub")), phone.getString("id"))

        val accounts = org.json.JSONArray().put(JSONObject().put("username", "me@example.com").put("password", "p@ss \"word\" عربي"))
        val response = ProtocolV2.sealResponse(req, phone.getString("id"), { VaultCrypto.signEcdsaRaw(sign, it) }, JSONObject().put("origin", "https://bank.example").put("accounts", accounts))

        val p = fx.getJSONObject("pair")
        val phones = listOf(ProtocolV2.PhoneKey(phone.getString("id"), phone.getString("signPub"), phone.getString("ecdhPub"), "Pixel"))
        val mac = ProtocolV2.pairMac(VaultCrypto.fromB64u(p.getString("secret")), p.getString("pairId"), p.getString("fp"), p.getString("vaultId"), phones)
        val pairAnswer = JSONObject().put("vaultId", p.getString("vaultId")).put("phones", ProtocolV2.phonesJson(phones)).put("mac", VaultCrypto.toB64u(mac))

        // a certificate for a browser, as approveComputer() writes it
        val bSign = fx.getString("browserSignPub")
        val label = "Edge, Windows"
        val cert = VaultCrypto.toB64u(VaultCrypto.signEcdsaRaw(sign, VaultCrypto.utf8(ProtocolV2.deviceCertTranscript(p.getString("vaultId"), "browser", bSign, bSign, label))))
        val certDevice = JSONObject().put("id", ProtocolV2.deviceIdOf(bSign)).put("kind", "browser").put("signPub", bSign).put("ecdhPub", bSign).put("label", label).put("cert", cert)

        File(dir, "kotlin-output.json").writeText(
            JSONObject().put("response", response).put("pairAnswer", pairAnswer).put("cert", certDevice).toString()
        )
    }
}
