package io.github.aloubyansky.cryptid.model;

import io.github.aloubyansky.cryptid.CryptoAssetProperties;

/**
 * What an asset is, which decides equality: no place, no relations.
 *
 * @param name the asset's name, e.g. {@code AES-256-GCM}
 * @param properties its properties
 */
public record AssetContent(String name, CryptoAssetProperties properties) {
}
