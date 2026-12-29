---
title: "One Day Research: CVE-2026-54512 and CVE-2026-110879"
description: "Understanding two jackson-databind PolymorphicTypeValidator bypasses and how the incomplete first patch left multiple paths vulnerable."
date: 2026-11-01
draft: true
authors:
  - t4k1
tags:
  - java
  - jackson
  - deserialization
  - cve
---

## TL;DR

`jackson-databind` supports polymorphic deserialization, where a type ID in the JSON tells Jackson which class to instantiate. A `PolymorphicTypeValidator` (PTV) is supposed to restrict which classes are allowed.

**CVE-2026-54512** bypassed the PTV by putting a denied class inside the generic parameters of an allowed class. Jackson validated the outer class, parsed the full type, and instantiated the inner class without validating it.

The patch added validation for generic parameters, but the validation was built on assumptions that were not always true. **CVE-2026-110879** bypassed that patch through multiple paths:

- `allowIfBaseType(...)` could replace the configured PTV with an allow-all validator.
- The default Jackson 3 validator could receive a generic argument that had never passed the required subtype check.

In all cases, a class rejected as a direct type ID could still be accepted when smuggled inside another type.

## Finding affected targets

GitHub lists public projects and packages using `jackson-databind` in its [dependency graph](https://github.com/FasterXML/jackson-databind/network/dependents).

| CVE | Affected versions | Fixed version |
| --- | --- | --- |
| CVE-2026-54512 | `>= 2.10.0, < 2.18.8` | `2.18.8` |
| CVE-2026-54512 | `>= 2.19.0, < 2.21.4` | `2.21.4` |
| CVE-2026-54512 | `>= 3.0.0, < 3.1.4` | `3.1.4` |
| CVE-2026-110879 | `>= 2.10.0, <= 2.18.11` | `2.18.12` |
| CVE-2026-110879 | `>= 2.19.0, <= 2.21.7` | `2.21.8` |
| CVE-2026-110879 | `>= 2.22.0, <= 2.22.3` | `2.22.4` |
| CVE-2026-110879 | `>= 3.0.0, <= 3.1.7` | `3.1.8` |
| CVE-2026-110879 | `>= 3.2.0, <= 3.2.3` | `3.2.4` |

## Background

### Polymorphism

In Java, polymorphism means a variable declared as a base type can hold an object of a more specific subtype:

```java
Animal animal = new Dog();
```

`Animal` is the base type, while `Dog` is the concrete class created at runtime.

### Generic types

Generics allow one class to contain another type as a parameter:

```java
ArrayList<Gadget>
```

Here, `ArrayList` is the outer or container class, and `Gadget` is the inner generic argument. Both are classes, so validating the outer class does not mean the inner class is safe.

### Jackson polymorphic deserialization

With polymorphic deserialization, a type ID in the JSON tells Jackson which concrete class to create:

```java
@JsonTypeInfo(use = JsonTypeInfo.Id.CLASS, property = "@class")
public interface Message {
}

public static class TextMessage implements Message {
    public String text;
}

String json = "{\"@class\":\"example.TextMessage\",\"text\":\"hello\"}";
Message message = new JsonMapper().readValue(json, Message.class);
```

The value of `@class` tells Jackson to create a `TextMessage`, even though the declared type is `Message`. Because allowing an attacker to choose any class is dangerous, Jackson uses a PTV to approve or deny type IDs.

For example, a PTV can allowlist `ArrayList`:

```java
public static class Container {
    @JsonTypeInfo(use = JsonTypeInfo.Id.CLASS,
            include = JsonTypeInfo.As.WRAPPER_ARRAY)
    public Object value;
}

BasicPolymorphicTypeValidator ptv = BasicPolymorphicTypeValidator.builder()
        .allowIfSubType("java.util.ArrayList")
        .build();

ObjectMapper mapper = JsonMapper.builder()
        .polymorphicTypeValidator(ptv)
        .build();

String json = "{\"value\":[\"java.util.ArrayList\",[\"hello\"]]}";
Container result = mapper.readValue(json, Container.class);
```

When `readValue()` sees the `java.util.ArrayList` type ID, the mapper sends it to the PTV. The PTV allows it, so Jackson creates the `ArrayList`.

The problem is that a generic type ID can contain another class inside the allowed one:

```text
java.util.ArrayList<com.evil.Gadget>
```

The PTV allows the outer `ArrayList`, but the inner `Gadget` still needs its own validation.

## CVE-2026-54512

### Root cause

The vulnerable code was in [`_resolveAndValidateGeneric()`](https://github.com/FasterXML/jackson-databind/blob/01d1692c8d0ed03e51a0e3c4f8a9e6908e4931e5/src/main/java/com/fasterxml/jackson/databind/DatabindContext.java).

It first removed everything after `<` and validated only the outer class name:

```java
PolymorphicTypeValidator.Validity vld = ptv.validateSubClassName(
        config, baseType, subClass.substring(0, ltIndex));
```

It then parsed the complete canonical type:

```java
JavaType subType = getTypeFactory().constructFromCanonical(subClass);
```

So the security decision and the type Jackson constructed were different:

```java
validate("java.util.ArrayList");

constructFromCanonical(
    "java.util.ArrayList<com.evil.Gadget>"
);
```

Only `ArrayList` passed the PTV, but `constructFromCanonical()` resolved both classes. Jackson then created a deserializer for the list and instantiated `Gadget` for its elements.

### PoC

The bypass uses an allowed outer type and a denied inner type:

```json
{"value":["java.util.ArrayList<com.evil.EvilGadget>",[{"cmd":"calc.exe"}]]}
```

The PTV sees the allowed `ArrayList`. The inner `EvilGadget` is resolved and instantiated without passing the same validation.

This gives arbitrary class instantiation. Reaching RCE still depends on a useful gadget being present in the application's classpath and reachable through the deserialization path.

### Patch

The patch recursively validated generic parameters after constructing the full `JavaType`:

```java
for (int i = 0, n = subType.containedTypeCount(); i < n; ++i) {
    _validateTypeParameter(baseType, subType.containedType(i), ptv, config);
}
```

This fixed the original case, where only the outer class was checked. The problem was that `_validateTypeParameter()` still trusted the PTV and subtype state it received from the surrounding code.

## CVE-2026-110879: the incomplete fix

The first patch added the missing loop, but it did not make sure every inner type was checked under the same rules as a direct type ID.

### Path 1: `allowIfBaseType(...)`

`validateBaseType()` runs before `_resolveAndValidateGeneric()`. If the configured PTV approves the base type, `StdTypeResolverBuilder.verifyBaseTypeValidity()` replaces it with `LaissezFaireSubTypeValidator` as an optimization.

That replacement validator always returns `ALLOWED`.

The recursive loop from the first patch still runs, but every inner type is passed to an allow-all validator. The checks are there, but they are useless.

The test added with the first fix literally warned about this:

```java
// NOTE: only polymorphicTypeValidator() is set (no activateDefaultTyping and no
// allowIfBaseType(Object)). validateBaseType returning INDETERMINATE keeps the
// original PTV in force; an ALLOWED return value would swap in
// LaissezFaireSubTypeValidator and would defeat the per-subtype check.
```

[That comment is in the original patch](https://github.com/FasterXML/jackson-databind/blob/434d6c511de7fdd9872f29157aafb6162d12d8d5/src/test/java/com/fasterxml/jackson/databind/jsontype/vld/BasicPTVGenericParameterBypassTest.java#L72-L75). It describes the remaining bypass directly. I think this is pretty stupid. If you know the fix is incomplete.     
why wait five months until someone finds exactly what you expected? Dumb and sloppy, in my opinion.

### Path 2: default Jackson 3 validator

This path does not need an application-defined `allowIfBaseType(...)` rule.

Assume `Env<T>` implements `Msg`, but `Gadget` does not. Jackson should reject `Gadget` when the declared base type is `Msg`:

```java
if (!Msg.class.isAssignableFrom(Gadget.class)) {
    reject("Not a subtype");
}
```

Jackson performs that check for a direct type ID. In the generic-argument path, it passed `Gadget` to the validator as though the subtype relationship had already been proven.

The difference looks like this:

```json
{"msg":{"@class":"pkg.Gadget","cmd":"x"}}
```

The direct `Gadget` type is rejected as not being a subtype of `Msg`.

```json
{"msg":{"@class":"pkg.Env<pkg.Gadget>","payload":{"cmd":"x"}}}
```

The outer `Env` is a valid `Msg`, and the inner `Gadget` was accepted even though it is not. The constructor and attacker-controlled setters could then run.

So CVE-2026-110879 was not only one missed generic check. It covered different paths that all made the same mistake: approval of an outer type leaked into classes nested inside it.

### Final patch

The final fix validates classes inside generic parameters as if each class was supplied directly.

Approving an outer or base type no longer approves unrelated inner classes. The fix was completed in [PR #6287](https://github.com/FasterXML/jackson-databind/pull/6287).

::::note
I think there are still more bugs to be found here. After spending time reading the CVEs, reports, and comments, I saw developers using AI while working on bug fixes. Combined with how incomplete the first patch was, I believe there are still validation paths left to find.
::::

## References

- [CVE-2026-54512 advisory](https://github.com/advisories/GHSA-j3rv-43j4-c7qm)
- [CVE-2026-54512 patch](https://github.com/FasterXML/jackson-databind/commit/434d6c511de7fdd9872f29157aafb6162d12d8d5)
- [CVE-2026-110879 advisory](https://github.com/FasterXML/jackson-databind/security/advisories/GHSA-m8xf-2cr7-77ph)
- [CVE-2026-110879 fix: PR #6287](https://github.com/FasterXML/jackson-databind/pull/6287)

