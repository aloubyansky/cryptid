package io.github.aloubyansky.cryptid.reach;

import java.util.Set;

/**
 * A class a method creates by reflection without naming it: a service it asks a provider for, whose
 * class the provider registered by name. The method creates it if both it and a method registering
 * the class are reached.
 *
 * @param artifact the path of the artifact with the method
 * @param method the method, {@code owner.name+descriptor} with the internal class name
 * @param provider the path of the artifact registering the class
 * @param registeredIn the methods registering it there, any of which may, keys as {@code method}
 * @param className the internal name of the registered class
 */
public record ServiceCreation(String artifact, String method, String provider, Set<String> registeredIn, String className) {
}
