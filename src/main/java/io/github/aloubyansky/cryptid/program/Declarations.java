package io.github.aloubyansky.cryptid.program;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

import io.smallrye.classfile.Annotation;
import io.smallrye.classfile.AnnotationElement;
import io.smallrye.classfile.AnnotationValue;
import io.smallrye.classfile.Attributes;
import io.smallrye.classfile.ClassModel;
import io.smallrye.classfile.MethodModel;
import io.smallrye.classfile.attribute.RuntimeInvisibleAnnotationsAttribute;
import io.smallrye.classfile.attribute.RuntimeInvisibleParameterAnnotationsAttribute;
import io.smallrye.classfile.attribute.RuntimeVisibleAnnotationsAttribute;
import io.smallrye.classfile.attribute.RuntimeVisibleParameterAnnotationsAttribute;

/** Reads what a class declares, with the annotations of interest. */
final class Declarations {

    private Declarations() {
    }

    /**
     * Reads a class's declaration.
     *
     * @param cm the class
     * @param ofInterest tests an annotation type's binary name; others are left out
     * @param allMethods whether to include the class and every method in any case; otherwise only
     *        with an annotation of interest, on them or on a parameter
     * @return the declaration, or {@code null} if there's nothing to include
     */
    static ClassDeclaration of(ClassModel cm, Predicate<String> ofInterest, boolean allMethods) {
        final List<AnnotationInstance> classAnnotations = annotations(
                cm.findAttribute(Attributes.runtimeVisibleAnnotations())
                        .map(RuntimeVisibleAnnotationsAttribute::annotations).orElse(List.of()),
                cm.findAttribute(Attributes.runtimeInvisibleAnnotations())
                        .map(RuntimeInvisibleAnnotationsAttribute::annotations).orElse(List.of()),
                ofInterest);
        final List<MethodDeclaration> methods = new ArrayList<>();
        for (MethodModel mm : cm.methods()) {
            final List<AnnotationInstance> annotations = annotations(
                    mm.findAttribute(Attributes.runtimeVisibleAnnotations())
                            .map(RuntimeVisibleAnnotationsAttribute::annotations).orElse(List.of()),
                    mm.findAttribute(Attributes.runtimeInvisibleAnnotations())
                            .map(RuntimeInvisibleAnnotationsAttribute::annotations).orElse(List.of()),
                    ofInterest);
            final List<List<Annotation>> visible = mm.findAttribute(Attributes.runtimeVisibleParameterAnnotations())
                    .map(RuntimeVisibleParameterAnnotationsAttribute::parameterAnnotations).orElse(List.of());
            final List<List<Annotation>> invisible = mm.findAttribute(Attributes.runtimeInvisibleParameterAnnotations())
                    .map(RuntimeInvisibleParameterAnnotationsAttribute::parameterAnnotations).orElse(List.of());
            final int paramCount = Math.max(visible.size(), invisible.size());
            List<List<AnnotationInstance>> parameters = List.of();
            boolean anyParameter = false;
            if (paramCount > 0) {
                parameters = new ArrayList<>(paramCount);
                for (int p = 0; p < paramCount; p++) {
                    final List<AnnotationInstance> pa = annotations(
                            p < visible.size() ? visible.get(p) : List.of(),
                            p < invisible.size() ? invisible.get(p) : List.of(), ofInterest);
                    anyParameter |= !pa.isEmpty();
                    parameters.add(pa);
                }
            }
            if (allMethods || !annotations.isEmpty() || anyParameter) {
                methods.add(new MethodDeclaration(mm.methodName().stringValue() + mm.methodType().stringValue(),
                        mm.flags().flagsMask(), annotations, anyParameter ? parameters : List.of()));
            }
        }
        return allMethods || !classAnnotations.isEmpty() || !methods.isEmpty()
                ? new ClassDeclaration(cm.thisClass().asInternalName(), cm.flags().flagsMask(), classAnnotations, methods)
                : null;
    }

    private static List<AnnotationInstance> annotations(List<Annotation> visible,
            List<Annotation> invisible, Predicate<String> ofInterest) {
        if (visible.isEmpty() && invisible.isEmpty()) {
            return List.of();
        }
        List<AnnotationInstance> result = null;
        result = collectAnnotations(visible, ofInterest, result);
        result = collectAnnotations(invisible, ofInterest, result);
        return result == null ? List.of() : result;
    }

    private static List<AnnotationInstance> collectAnnotations(List<Annotation> list, Predicate<String> ofInterest,
            List<AnnotationInstance> result) {
        for (Annotation a : list) {
            final String type = binaryName(a.className().stringValue());
            if (!ofInterest.test(type)) {
                continue;
            }
            final Map<String, Object> values = new LinkedHashMap<>();
            for (AnnotationElement e : a.elements()) {
                final Object v = value(e.value());
                if (v != null) {
                    values.put(e.name().stringValue(), v);
                }
            }
            if (result == null) {
                result = new ArrayList<>(2);
            }
            result.add(new AnnotationInstance(type, values));
        }
        return result;
    }

    /** An annotation element's value, or {@code null} for a nested annotation. */
    private static Object value(AnnotationValue v) {
        if (v instanceof AnnotationValue.OfString s) {
            return s.stringValue();
        } else if (v instanceof AnnotationValue.OfConstant c) {
            return c.resolvedValue();
        } else if (v instanceof AnnotationValue.OfEnum e) {
            return binaryName(e.className().stringValue()) + "." + e.constantName().stringValue();
        } else if (v instanceof AnnotationValue.OfClass c) {
            return binaryName(c.className().stringValue());
        } else if (v instanceof AnnotationValue.OfArray a) {
            final List<Object> values = new ArrayList<>(a.values().size());
            for (AnnotationValue element : a.values()) {
                final Object o = value(element);
                if (o != null) {
                    values.add(o);
                }
            }
            return values;
        }
        return null;
    }

    /** The binary name of a type descriptor, e.g. {@code Ljakarta/ws/rs/GET;}: {@code jakarta.ws.rs.GET}. */
    private static String binaryName(String descriptor) {
        return JarModels.stripDescriptor(descriptor).replace('/', '.');
    }
}
