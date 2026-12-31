package io.github.aloubyansky.cryptid.bytecode;

import java.util.Collection;
import java.util.Map;
import java.util.Set;

import io.github.aloubyansky.cryptid.bytecode.AVal.PendingKey;
import io.github.aloubyansky.cryptid.program.JarModels;

/**
 * What's known so far, as {@link MethodInterpreter} reads it while interpreting a method, and
 * {@link HeapView} following objects. Nothing can be changed through it: what a method stores and
 * what its calls give is its interpretation's result. Who keeps the facts may note what's read, to
 * have the method interpreted again when that changes.
 */
interface Reads {

    // ---- the program

    /** The classes of the artifact being analyzed. */
    JarModels models();

    /** Which methods and fields are other analyzed artifacts', and what's known of them. */
    ExternalReturns externalReturns();

    /**
     * The ordinals of an enum's constants, by constant name.
     *
     * @param enumOwner internal name of the enum class
     * @return constant name -> ordinal
     */
    Map<String, Integer> enumOrdinals(String enumOwner);

    /**
     * The case a synthetic {@code $SwitchMap$} field has for an enum constant.
     *
     * @param mapOwner internal name of the class holding the switch map
     * @param mapName the switch map field's name
     * @param ordinal the enum constant's ordinal
     * @return the case, or {@code null} if the map has none for it
     */
    Integer switchMapCase(String mapOwner, String mapName, int ordinal);

    // ---- numbers: the same thing always gets the same one

    /**
     * The number of a site creating or returning objects.
     *
     * @param method the method it's in, {@code owner.name+descriptor}
     * @param index the instruction's index in the method's code elements
     * @return the site id
     */
    int siteId(String method, int index);

    /** Whether a site is in the analysis: others are of objects created in other artifacts. */
    boolean owns(int site);

    /** The method a site of the analysis is in. */
    String methodOf(int site);

    /** The key standing for a lookup resolved where its method is called. */
    PendingKey pendingKey(Heap.Pending pending);

    /** The lookup a key stands for. */
    Heap.Pending pending(PendingKey key);

    // ---- methods and fields

    /**
     * What's stored into a field.
     *
     * @param field {@code owner.name}
     * @return its value, {@link AVal#PENDING} if it has none yet, or {@code null} if nothing is stored into it
     */
    AVal field(String field);

    /**
     * What of a field's value some objects hold.
     *
     * @param method the method reading it
     * @param field {@code owner.name}
     * @param objects the sites creating the objects
     * @param value what's stored into it in any object
     * @return what they hold, or {@link AVal#PENDING} if it isn't known yet
     */
    AVal held(String method, String field, Collection<Integer> objects, AVal value);

    /**
     * What an exact or dispatchable method of this artifact returns.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return its summary, {@link AVal#PENDING} if it isn't made yet, or {@code null} if it has none
     */
    AVal returned(String method);

    /** Whether a method of this artifact may return its receiver. */
    boolean returnsReceiver(String method);

    /**
     * What a call to a method of another analyzed artifact returns.
     *
     * @param callee the called method, {@code owner.name+descriptor} as referenced
     * @return its summary, {@link ExternalReturns#PENDING_SUMMARY} if it isn't made yet, or {@code null}
     */
    ExternalReturns.Summary externalReturned(String callee);

    /**
     * What a dispatched call to a resolved method of another analyzed artifact returns.
     *
     * @param target the resolved method, {@code owner.name+descriptor}
     * @return its summary, {@link ExternalReturns#PENDING_SUMMARY} if it isn't made yet, or {@code null}
     */
    ExternalReturns.Summary externalDispatched(String target);

    /**
     * What a static field of another analyzed artifact holds.
     *
     * @param field {@code owner.name}
     * @return its value, {@link ExternalReturns#PENDING} if it isn't made yet, or {@code null}
     */
    AVal.Passed externalField(String field);

    /**
     * What a method of this artifact returns for the constants a call gives the parameters
     * selecting it.
     *
     * @param target the method, {@code owner.name+descriptor}
     * @param selectors the selecting parameters, one bit each
     * @param args the call's arguments
     * @param given the constants the calling method is interpreted with
     * @return what it returns, or {@code null} if that can't be told
     */
    AVal evaluated(String target, long selectors, AVal[] args, MethodInput given);

    /** As {@link #evaluated}, for a method of another artifact. */
    AVal externalEvaluated(String callee, long selectors, AVal[] args);

    /**
     * What a method of this artifact returns, called with objects of some classes, where these may
     * tell more than its summary.
     *
     * @param target the method, {@code owner.name+descriptor}
     * @param summary what it returns for any
     * @param classes the classes
     * @return what it returns, or {@code null} for the summary
     */
    AVal returnedGiven(String target, AVal summary, GivenObjects classes);

    /** As {@link #returnedGiven}, for a method of another artifact. */
    AVal externalReturnedGiven(String target, AVal summary, GivenObjects classes);

    // ---- objects

    /** What's published of a site, or {@code null}. Not noted as read, see {@link #originRead}. */
    Origin origin(int site);

    /** Has it noted that what's known of a site is read, the interpreted method's own included. */
    void originRead(int site);

    /** The origins of the objects an exact method may return, by site. */
    Set<Integer> returnedObjects(String method);

    /** What an array's creating method stored into its elements. */
    AVal elements(int array);

    /** Whether other code than an array's creating method may write its elements; read with {@link #elements}. */
    boolean leaked(int array);

    /**
     * What a map holds under constant keys.
     *
     * @param map the map's allocation site
     * @return key -> the objects stored under it
     */
    Map<Object, AVal> entries(int map);

    /** What a map holds under keys that aren't known, or {@code null}; read with {@link #entries}. */
    AVal anyKey(int map);
}
