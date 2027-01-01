package io.github.aloubyansky.cryptid.bytecode;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

/**
 * The numbers of a program's allocation and call sites: an object created at a site is the same
 * wherever a value refers to it.
 *
 * <p>
 * Numbers are given by one thread at a time; the method of a number given is found by any.
 */
final class SiteIds {

    /** Method -> index of an instruction in its code -> the site's number. */
    private final Map<String, Map<Integer, Integer>> sites = new HashMap<>();
    /** By number, the method the site is in. */
    private volatile String[] methods = new String[1024];
    private int count;

    /**
     * The number of a site, the same each time.
     *
     * @param method the method it's in, {@code owner.name+descriptor}
     * @param index the instruction's index in the method's code elements
     * @return the number
     */
    int id(String method, int index) {
        return sites.computeIfAbsent(method, k -> new HashMap<>()).computeIfAbsent(index, k -> {
            if (count == methods.length) {
                methods = Arrays.copyOf(methods, count * 2);
            }
            methods[count] = method;
            return count++;
        });
    }

    /**
     * The method a site is in.
     *
     * @param site the site's number
     * @return the method, {@code owner.name+descriptor}
     */
    String methodOf(int site) {
        return methods[site];
    }

    /** Where the sites are, for comparing interpretations: {@code method#index} by number. */
    Map<Integer, String> keys() {
        final Map<Integer, String> result = new HashMap<>();
        sites.forEach((method, ids) -> ids.forEach((index, id) -> result.put(id, method + "#" + index)));
        return result;
    }
}
