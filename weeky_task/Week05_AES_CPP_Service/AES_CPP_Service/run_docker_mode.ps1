$image = "aes-cpp-service:v1.0"
$outLog = "results_docker_modes.txt"

# Tao moi hoac lam sach file log
Set-Content -Path $outLog -Value "===========================================================" -Encoding utf8
Add-Content -Path $outLog -Value "       AES MODES ENCRYPT & DECRYPT DOCKER DEMO REPORT      " -Encoding utf8
Add-Content -Path $outLog -Value "===========================================================" -Encoding utf8

function Run-Docker-Demo {
    param (
        [string]$Mode,
        [string]$CommonParams,
        [string]$PlaintextValue
    )
    Add-Content -Path $outLog -Value "" -Encoding utf8
    Add-Content -Path $outLog -Value "-----------------------------------------------------------" -Encoding utf8
    Add-Content -Path $outLog -Value "MODE: $Mode" -Encoding utf8
    Add-Content -Path $outLog -Value "-----------------------------------------------------------" -Encoding utf8
    
    # 1. Encrypt bang Docker
    Add-Content -Path $outLog -Value "[DOCKER ENCRYPT COMMAND]" -Encoding utf8
    $encCmd = "docker run --rm $image --mode $Mode --operation encrypt $CommonParams --plaintext $PlaintextValue"
    Add-Content -Path $outLog -Value $encCmd -Encoding utf8
    
    $encOutput = Invoke-Expression $encCmd 2>&1
    Add-Content -Path $outLog -Value $encOutput -Encoding utf8
    
    # Loc chuoi Result hex
    $hexMatch = ($encOutput | Select-String "Result hex\s*:\s*([0-9a-fA-F]+)")
    if ($hexMatch) {
        $cipherHex = $hexMatch.Matches[0].Groups[1].Value
        
        # 2. Decrypt bang Docker
        Add-Content -Path $outLog -Value "" -Encoding utf8
        Add-Content -Path $outLog -Value "[DOCKER DECRYPT COMMAND]" -Encoding utf8
        $decCmd = "docker run --rm $image --mode $Mode --operation decrypt $CommonParams --ciphertext hex:$cipherHex"
        Add-Content -Path $outLog -Value $decCmd -Encoding utf8
        
        $decOutput = Invoke-Expression $decCmd 2>&1
        Add-Content -Path $outLog -Value $decOutput -Encoding utf8
    }
}

# 1. ECB
Run-Docker-Demo -Mode "ECB" -CommonParams "--key hex:000102030405060708090a0b0c0d0e0f" -PlaintextValue "text:HelloAES128ECB01"

# 2. CBC
Run-Docker-Demo -Mode "CBC" -CommonParams "--key hex:000102030405060708090a0b0c0d0e0f --iv hex:00000000000000000000000000000001" -PlaintextValue "text:HelloAES128CBC01"

# 3. CFB
Run-Docker-Demo -Mode "CFB" -CommonParams "--key hex:000102030405060708090a0b0c0d0e0f --iv hex:00000000000000000000000000000001 --segment-size 128" -PlaintextValue "text:StreamDataCFB128"

# 4. OFB
Run-Docker-Demo -Mode "OFB" -CommonParams "--key hex:000102030405060708090a0b0c0d0e0f --iv hex:00000000000000000000000000000001" -PlaintextValue "text:StreamDataOFB128"

# 5. CTR
Run-Docker-Demo -Mode "CTR" -CommonParams "--key hex:000102030405060708090a0b0c0d0e0f --iv hex:00000000000000000000000000000001" -PlaintextValue "text:HelloAES128CTR01"

# 6. GCM
Run-Docker-Demo -Mode "GCM" -CommonParams "--key hex:000102030405060708090a0b0c0d0e0f --nonce hex:00112233445566778899aabb --aad text:header_meta" -PlaintextValue "text:SecretGCMMessage"

# 7. CCM
Run-Docker-Demo -Mode "CCM" -CommonParams "--key hex:000102030405060708090a0b0c0d0e0f --nonce hex:00112233445566778899aabbcc --aad text:ccm_aad" -PlaintextValue "text:CCMPayloadData12"

# 8. GCM-SIV
Run-Docker-Demo -Mode "GCM-SIV" -CommonParams "--key hex:000102030405060708090a0b0c0d0e0f --nonce hex:00112233445566778899aabb --aad text:siv_meta" -PlaintextValue "text:GCMSIVSecretData"

# 9. XTS
Run-Docker-Demo -Mode "XTS" -CommonParams "--key hex:000102030405060708090a0b0c0d0e0f --xts-key hex:101112131415161718191a1b1c1d1e1f --tweak hex:00000000000000000000000000000001" -PlaintextValue "text:SectorDataBlock01"

# 10. KW
Run-Docker-Demo -Mode "KW" -CommonParams "--key hex:000102030405060708090a0b0c0d0e0f" -PlaintextValue "hex:00112233445566778899aabbccddeeff"

# 11. KWP
Run-Docker-Demo -Mode "KWP" -CommonParams "--key hex:000102030405060708090a0b0c0d0e0f" -PlaintextValue "hex:001122334455667788"

# 12. GMAC
Add-Content -Path $outLog -Value "" -Encoding utf8
Add-Content -Path $outLog -Value "-----------------------------------------------------------" -Encoding utf8
Add-Content -Path $outLog -Value "MODE: GMAC" -Encoding utf8
Add-Content -Path $outLog -Value "-----------------------------------------------------------" -Encoding utf8
Add-Content -Path $outLog -Value "[DOCKER GENERATE MAC COMMAND]" -Encoding utf8
$gmacGenCmd = "docker run --rm $image --mode GMAC --operation generate --key hex:000102030405060708090a0b0c0d0e0f --nonce hex:00112233445566778899aabb --aad text:AuthOnlyPayload"
Add-Content -Path $outLog -Value $gmacGenCmd -Encoding utf8
$gmacOutput = Invoke-Expression $gmacGenCmd 2>&1
Add-Content -Path $outLog -Value $gmacOutput -Encoding utf8

$gmacHexMatch = ($gmacOutput | Select-String "Result hex\s*:\s*([0-9a-fA-F]+)")
if ($gmacHexMatch) {
    $tagHex = $gmacHexMatch.Matches[0].Groups[1].Value
    Add-Content -Path $outLog -Value "" -Encoding utf8
    Add-Content -Path $outLog -Value "[DOCKER VERIFY MAC COMMAND]" -Encoding utf8
    $gmacVerCmd = "docker run --rm $image --mode GMAC --operation verify --key hex:000102030405060708090a0b0c0d0e0f --nonce hex:00112233445566778899aabb --aad text:AuthOnlyPayload --token hex:$tagHex"
    Add-Content -Path $outLog -Value $gmacVerCmd -Encoding utf8
    $gmacVerOutput = Invoke-Expression $gmacVerCmd 2>&1
    Add-Content -Path $outLog -Value $gmacVerOutput -Encoding utf8
}

Write-Host "Hoan tat chay qua Docker! Ket qua da ghi vao results_docker_modes.txt" -ForegroundColor Green