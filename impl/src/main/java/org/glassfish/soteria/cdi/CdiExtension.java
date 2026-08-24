/*
 * Copyright (c) 2024 Contributors to the Eclipse Foundation.
 * Copyright (c) 2015, 2026 Oracle and/or its affiliates and others. All rights reserved.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License v. 2.0, which is available at
 * http://www.eclipse.org/legal/epl-2.0.
 *
 * This Source Code may also be made available under the following Secondary
 * Licenses when the conditions for such availability set forth in the
 * Eclipse Public License v. 2.0 are satisfied: GNU General Public License,
 * version 2 with the GNU Classpath Exception, which is available at
 * https://www.gnu.org/software/classpath/license.html.
 *
 * SPDX-License-Identifier: EPL-2.0 OR GPL-2.0 WITH Classpath-exception-2.0
 */

package org.glassfish.soteria.cdi;

import jakarta.annotation.security.RolesAllowed;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.context.Dependent;
import jakarta.enterprise.event.Observes;
import jakarta.enterprise.inject.Any;
import jakarta.enterprise.inject.spi.AfterBeanDiscovery;
import jakarta.enterprise.inject.spi.Annotated;
import jakarta.enterprise.inject.spi.AnnotatedType;
import jakarta.enterprise.inject.spi.Bean;
import jakarta.enterprise.inject.spi.BeanManager;
import jakarta.enterprise.inject.spi.BeforeBeanDiscovery;
import jakarta.enterprise.inject.spi.DefinitionException;
import jakarta.enterprise.inject.spi.Extension;
import jakarta.enterprise.inject.spi.ProcessBean;
import jakarta.enterprise.inject.spi.ProcessManagedBean;
import jakarta.enterprise.inject.spi.ProcessSessionBean;
import jakarta.security.enterprise.authentication.mechanism.http.AutoApplySession;
import jakarta.security.enterprise.authentication.mechanism.http.BasicAuthenticationMechanismDefinition;
import jakarta.security.enterprise.authentication.mechanism.http.CustomFormAuthenticationMechanismDefinition;
import jakarta.security.enterprise.authentication.mechanism.http.FormAuthenticationMechanismDefinition;
import jakarta.security.enterprise.authentication.mechanism.http.HttpAuthenticationMechanism;
import jakarta.security.enterprise.authentication.mechanism.http.HttpAuthenticationMechanismHandler;
import jakarta.security.enterprise.authentication.mechanism.http.JwtAuthenticationMechanismDefinition;
import jakarta.security.enterprise.authentication.mechanism.http.LoginToContinue;
import jakarta.security.enterprise.authentication.mechanism.http.OpenIdAuthenticationMechanismDefinition;
import jakarta.security.enterprise.authentication.mechanism.http.RememberMe;
import jakarta.security.enterprise.identitystore.DatabaseIdentityStoreDefinition;
import jakarta.security.enterprise.identitystore.IdentityStore;
import jakarta.security.enterprise.identitystore.IdentityStoreHandler;
import jakarta.security.enterprise.identitystore.InMemoryIdentityStoreDefinition;
import jakarta.security.enterprise.identitystore.LdapIdentityStoreDefinition;

import java.lang.annotation.Annotation;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.stream.Stream;

import org.glassfish.soteria.SecurityContextImpl;
import org.glassfish.soteria.SoteriaServiceProviders;
import org.glassfish.soteria.cdi.spi.BeanDecorator;
import org.glassfish.soteria.cdi.spi.WebXmlLoginConfig;
import org.glassfish.soteria.identitystores.DatabaseIdentityStore;
import org.glassfish.soteria.identitystores.InMemoryIdentityStore;
import org.glassfish.soteria.identitystores.JWTIdentityStore;
import org.glassfish.soteria.identitystores.LdapIdentityStore;
import org.glassfish.soteria.identitystores.hash.Pbkdf2PasswordHashImpl;
import org.glassfish.soteria.identitystores.jwt.JWTConfiguration;
import org.glassfish.soteria.mechanisms.BasicAuthenticationMechanism;
import org.glassfish.soteria.mechanisms.CustomFormAuthenticationMechanism;
import org.glassfish.soteria.mechanisms.DefaultHttpAuthenticationMechanismHandler;
import org.glassfish.soteria.mechanisms.FormAuthenticationMechanism;
import org.glassfish.soteria.mechanisms.JWTAuthenticationMechanism;
import org.glassfish.soteria.mechanisms.OpenIdAuthenticationMechanism;
import org.glassfish.soteria.mechanisms.openid.OpenIdIdentityStore;
import org.glassfish.soteria.mechanisms.openid.controller.AuthenticationController;
import org.glassfish.soteria.mechanisms.openid.controller.ConfigurationController;
import org.glassfish.soteria.mechanisms.openid.controller.JWTValidator;
import org.glassfish.soteria.mechanisms.openid.controller.NonceController;
import org.glassfish.soteria.mechanisms.openid.controller.ProviderMetadataController;
import org.glassfish.soteria.mechanisms.openid.controller.StateController;
import org.glassfish.soteria.mechanisms.openid.controller.TokenController;
import org.glassfish.soteria.mechanisms.openid.controller.UserInfoController;
import org.glassfish.soteria.mechanisms.openid.domain.OpenIdContextImpl;

import static java.util.Collections.addAll;
import static java.util.stream.Collectors.joining;
import static org.glassfish.soteria.cdi.CdiUtils.addAnnotatedTypes;
import static org.glassfish.soteria.cdi.CdiUtils.createQualifierAnnotationInstances;
import static org.glassfish.soteria.cdi.CdiUtils.getAnnotation;
import static org.glassfish.soteria.cdi.CdiUtils.getBeanReference;

public class CdiExtension implements Extension {

    private static final Logger LOGGER = Logger.getLogger(CdiExtension.class.getName());

    /**
     * State collected during bean discovery, kept separately per bean archive.
     * <p>
     * A single {@code CdiExtension} instance is shared by the whole application (in an EAR that means the whole EAR,
     * shared across all its web modules). Keeping the discovered mechanisms, identity stores and roles per originating
     * module - and registering the resulting beans into that module's bean archive - keeps each web module isolated,
     * matching what a standalone WAR sees.
     * <p>
     * The stable per-module signal available in these events is the discovered class's {@link ClassLoader} - each
     * web module has its own module class loader - so module state is keyed by that.
     */
    private static final class ModuleState {

        private static final String SOTERIA_PACKAGE_PREFIX = "org.glassfish.soteria.";

        /**
         * A bean class local to the originating module. Used both to route synthetic beans into that module's bean
         * archive (Weld resolves the target archive from {@link Bean#getBeanClass()}) and to detect, later on, which
         * modules are visible from a given {@link BeanManager}. An application-owned managed bean is preferred so the
         * visibility probe in {@link #modulesVisibleFrom(BeanManager)} resolves reliably.
         */
        private Class<?> representativeBeanClass;
        private int representativeRank = -1;

        /**
         * Whether this module contributed at least one application-owned bean (i.e. not one of Soteria's own
         * infrastructure beans registered from the shared module). The class loader of Soteria's own module forms a
         * {@code ModuleState} too; it must not be treated as a web module for the {@code web.xml} fallback.
         */
        private boolean applicationModule;

        private final List<Bean<IdentityStore>> identityStoreBeans = new ArrayList<>();
        private final List<Bean<HttpAuthenticationMechanism>> authenticationMechanismBeans = new ArrayList<>();
        private final Set<String> rolesFromRolesAllowed = new HashSet<>();

        private boolean httpAuthenticationMechanismFound;

        void rememberModule(Class<?> beanClass, boolean managed) {
            if (beanClass == null) {
                return;
            }
            boolean applicationClass = !beanClass.getName().startsWith(SOTERIA_PACKAGE_PREFIX);
            if (applicationClass) {
                applicationModule = true;
            }
            // Prefer an application-owned managed bean (rank 2) over any application class (1) over anything else (0),
            // so the representative is a type that is actually resolvable through the module's BeanManager.
            int rank = applicationClass ? (managed ? 2 : 1) : 0;
            if (rank > representativeRank) {
                representativeRank = rank;
                representativeBeanClass = beanClass;
            }
        }

        boolean isSecurityModule() {
            return httpAuthenticationMechanismFound
                    || !authenticationMechanismBeans.isEmpty()
                    || !identityStoreBeans.isEmpty();
        }
    }

    // Keyed by the module class loader of the discovering class - each web module has its own.
    private final Map<ClassLoader, ModuleState> moduleStates = new HashMap<>();

    /**
     * OpenID definitions are collected globally rather than per module. Their consumers (e.g. {@code
     * ConfigurationController}) are registered once as annotated types in the extension's home bean archive and could
     * not see a definition routed into a child web module's archive.
     */
    private final List<Bean<?>> openIdDefinitionBeans = new ArrayList<>();

    private ModuleState stateFor(Class<?> beanClass) {  
        return moduleStates.computeIfAbsent(beanClass.getClassLoader(), cl -> new ModuleState());
    }

    public void register(@Observes BeforeBeanDiscovery beforeBean, BeanManager beanManager) {
        addAnnotatedTypes(beforeBean, beanManager,
            AutoApplySessionInterceptor.class,
            RememberMeInterceptor.class,
            LoginToContinueInterceptor.class,
            FormAuthenticationMechanism.class,
            CustomFormAuthenticationMechanism.class,
            SecurityContextImpl.class,
            IdentityStoreHandler.class,
            Pbkdf2PasswordHashImpl.class,

            // OpenID types
            AuthenticationController.class,
            ConfigurationController.class,
            NonceController.class,
            ProviderMetadataController.class,
            StateController.class,
            TokenController.class,
            UserInfoController.class,
            OpenIdContextImpl.class,
            OpenIdIdentityStore.class,
            OpenIdAuthenticationMechanism.class,
            JWTValidator.class
        );
    }

    public <T> void processBean(@Observes ProcessBean<T> eventIn, BeanManager beanManager) {
        ProcessBean<T> event = eventIn; // JDK8 u60 workaround
        Class<?> beanClass = event.getBean().getBeanClass();

        ModuleState state = stateFor(beanClass);
        state.rememberModule(beanClass, false);



        //   I D E N T I T Y    S T O R E S


        // InMemoryIdentityStoreDefinition

        Optional<InMemoryIdentityStoreDefinition> optionalInMemoryStore = getAnnotation(beanManager, event.getAnnotated(), InMemoryIdentityStoreDefinition.class);
        optionalInMemoryStore.ifPresent(inMemoryIdentityStoreDefinition -> {
            logActivatedIdentityStore(InMemoryIdentityStore.class, beanClass);

            state.identityStoreBeans.add(new CdiProducer<IdentityStore>()
                    .beanClass(beanClass)
                    .scope(ApplicationScoped.class)
                    .types(Object.class, IdentityStore.class, InMemoryIdentityStore.class)
                    .addToId(InMemoryIdentityStoreDefinition.class)
                    .addToId(beanClass)
                    .create(e -> new InMemoryIdentityStore(inMemoryIdentityStoreDefinition))
            );
        });


        // DatabaseIdentityStoreDefinition

        Optional<DatabaseIdentityStoreDefinition> optionalDBStore = getAnnotation(beanManager, event.getAnnotated(), DatabaseIdentityStoreDefinition.class);
        optionalDBStore.ifPresent(dataBaseIdentityStoreDefinition -> {
            logActivatedIdentityStore(DatabaseIdentityStoreDefinition.class, beanClass);

            state.identityStoreBeans.add(new CdiProducer<IdentityStore>()
                    .beanClass(beanClass)
                    .scope(ApplicationScoped.class)
                    .types(Object.class, IdentityStore.class, DatabaseIdentityStore.class)
                    .addToId(DatabaseIdentityStoreDefinition.class)
                    .addToId(beanClass)
                    .create(e -> new DatabaseIdentityStore(
                        DatabaseIdentityStoreDefinitionAnnotationLiteral.eval(
                            dataBaseIdentityStoreDefinition)))
            );
        });


        // LdapIdentityStoreDefinition

        Optional<LdapIdentityStoreDefinition> optionalLdapStore = getAnnotation(beanManager, event.getAnnotated(), LdapIdentityStoreDefinition.class);
        optionalLdapStore.ifPresent(ldapIdentityStoreDefinition -> {
            logActivatedIdentityStore(LdapIdentityStoreDefinition.class, beanClass);

            state.identityStoreBeans.add(new CdiProducer<IdentityStore>()
                    .beanClass(beanClass)
                    .scope(ApplicationScoped.class)
                    .types(Object.class, IdentityStore.class, LdapIdentityStore.class)
                    .addToId(LdapIdentityStoreDefinition.class)
                    .addToId(beanClass)
                    .create(e -> new LdapIdentityStore(
                        LdapIdentityStoreDefinitionAnnotationLiteral.eval(
                            ldapIdentityStoreDefinition)))
            );
        });



        //   A U T H E N T I C A T I O N     M E C H A N I S M S


        // BasicAuthenticationMechanism

        getAnnotation(beanManager, event.getAnnotated(), BasicAuthenticationMechanismDefinition.List.class)
            .ifPresent(list -> {
                for (var basicAuthenticationMechanismDefinition : list.value()) {
                    createBasicAuthenticationMechanismBean(state, basicAuthenticationMechanismDefinition, beanClass);
                }
        });

        getAnnotation(beanManager, event.getAnnotated(), BasicAuthenticationMechanismDefinition.class)
            .ifPresent(basicAuthenticationMechanismDefinition -> {
                createBasicAuthenticationMechanismBean(state, basicAuthenticationMechanismDefinition, beanClass);
        });


        // FormAuthenticationMechanism

        getAnnotation(beanManager, event.getAnnotated(), FormAuthenticationMechanismDefinition.List.class)
        .ifPresent(list -> {
            for (var formAuthenticationMechanismDefinition : list.value()) {
                createFormAuthenticationMechanismBean(state, formAuthenticationMechanismDefinition, beanClass);
            }
        });

        getAnnotation(beanManager, event.getAnnotated(), FormAuthenticationMechanismDefinition.class)
            .ifPresent(formAuthenticationMechanismDefinition -> {
                createFormAuthenticationMechanismBean(state, formAuthenticationMechanismDefinition, beanClass);
        });


        // CustomFormAuthenticationMechanism

        getAnnotation(beanManager, event.getAnnotated(), CustomFormAuthenticationMechanismDefinition.List.class)
            .ifPresent(list -> {
                for (var customFormAuthenticationMechanismDefinition : list.value()) {
                    createCustomFormAuthenticationMechanismBean(state, customFormAuthenticationMechanismDefinition, beanClass);
                }
        });

        getAnnotation(beanManager, event.getAnnotated(), CustomFormAuthenticationMechanismDefinition.class)
            .ifPresent(customFormAuthenticationMechanismDefinition -> {
                createCustomFormAuthenticationMechanismBean(state, customFormAuthenticationMechanismDefinition, beanClass);
        });


        // JwtAuthenticationMechanism

        getAnnotation(beanManager, event.getAnnotated(), JwtAuthenticationMechanismDefinition.List.class)
            .ifPresent(list -> {
                for (var jwtAuthenticationMechanismDefinition : list.value()) {
                    createJwtFormAuthenticationMechanismBean(state, jwtAuthenticationMechanismDefinition, beanClass);
                }
        });

        getAnnotation(beanManager, event.getAnnotated(), JwtAuthenticationMechanismDefinition.class)
            .ifPresent(jwtAuthenticationMechanismDefinition -> {
                createJwtFormAuthenticationMechanismBean(state, jwtAuthenticationMechanismDefinition, beanClass);
        });


        // OpenIdAuthenticationMechanism

        Optional<OpenIdAuthenticationMechanismDefinition> opentionalOpenIdMechanism = getAnnotation(beanManager, event.getAnnotated(), OpenIdAuthenticationMechanismDefinition.class);
        opentionalOpenIdMechanism.ifPresent(definition -> {
            logActivatedAuthenticationMechanism(OpenIdAuthenticationMechanismDefinition.class, beanClass);

            validateOpenIdParametersFormat(definition);

            state.authenticationMechanismBeans.add(new CdiProducer<HttpAuthenticationMechanism>()
                    .beanClass(beanClass)
                    .scope(ApplicationScoped.class)
                    .types(HttpAuthenticationMechanism.class)
                    .qualifiers(createQualifierAnnotationInstances(definition.qualifiers()))
                    .addToId(OpenIdAuthenticationMechanism.class)
                    .addToId(beanClass)
                    .create(e -> getBeanReference(OpenIdAuthenticationMechanism.class)));

            state.identityStoreBeans.add(new CdiProducer<IdentityStore>()
                    .beanClass(beanClass)
                    .scope(ApplicationScoped.class)
                    .types(IdentityStore.class)
                    .addToId(OpenIdIdentityStore.class)
                    .addToId(beanClass)
                    .create(e -> getBeanReference(OpenIdIdentityStore.class))
            );

            // The definition must stay visible to the globally-registered OpenID consumers (ConfigurationController
            // etc.), so it is routed to the extension's home archive rather than the discovering web module.
            openIdDefinitionBeans.add(new CdiProducer<OpenIdAuthenticationMechanismDefinition>()
                    .scope(ApplicationScoped.class)
                    .types(OpenIdAuthenticationMechanismDefinition.class)
                    .addToId("OpenId Definition")
                    .addToId(beanClass)
                    .create(e -> definition)
            );
        });



        if (event.getBean().getTypes().contains(HttpAuthenticationMechanism.class)) {
            // enabled bean implementing the HttpAuthenticationMechanism found
            state.httpAuthenticationMechanismFound = true;
        }

        checkForWrongUseOfInterceptors(event.getAnnotated(), beanClass);
    }

    private void createBasicAuthenticationMechanismBean(ModuleState state, BasicAuthenticationMechanismDefinition basicAuthenticationMechanismDefinition, Class<?> beanClass) {
        logActivatedAuthenticationMechanism(BasicAuthenticationMechanismDefinition.class, beanClass);

        state.authenticationMechanismBeans.add(new CdiProducer<HttpAuthenticationMechanism>()
                .beanClass(beanClass)
                .scope(ApplicationScoped.class)
                .types(Object.class, HttpAuthenticationMechanism.class, BasicAuthenticationMechanism.class)
                .qualifiers(createQualifierAnnotationInstances(basicAuthenticationMechanismDefinition.qualifiers()))
                .addToId(BasicAuthenticationMechanismDefinition.class + toString(basicAuthenticationMechanismDefinition.qualifiers()))
                .addToId(beanClass)
                .create(e -> new BasicAuthenticationMechanism(
                    BasicAuthenticationMechanismDefinitionAnnotationLiteral.eval(
                        basicAuthenticationMechanismDefinition))));
    }

    private String toString(Class<?>[] qualifiers) {
        return Arrays.stream(qualifiers)
                     .map(Object::toString)
                     .collect(joining(", "));

    }

    private void createFormAuthenticationMechanismBean(ModuleState state, FormAuthenticationMechanismDefinition formAuthenticationMechanismDefinition, Class<?> beanClass) {
        logActivatedAuthenticationMechanism(FormAuthenticationMechanismDefinition.class, beanClass);

        state.authenticationMechanismBeans.add(new CdiProducer<HttpAuthenticationMechanism>()
                .beanClass(beanClass)
                .scope(ApplicationScoped.class)
                .types(Object.class, HttpAuthenticationMechanism.class)
                .qualifiers(createQualifierAnnotationInstances(formAuthenticationMechanismDefinition.qualifiers()))
                .addToId(FormAuthenticationMechanismDefinition.class)
                .addToId(beanClass)
                .create(e -> {
                    FormAuthenticationMechanism authMethod = CdiUtils.getBeanReference(FormAuthenticationMechanism.class);

                    authMethod.setLoginToContinue(
                        LoginToContinueAnnotationLiteral.eval(formAuthenticationMechanismDefinition.loginToContinue()));

                    return authMethod;
                }));
    }

    private void createCustomFormAuthenticationMechanismBean(ModuleState state, CustomFormAuthenticationMechanismDefinition customFormAuthenticationMechanismDefinition, Class<?> beanClass) {
        logActivatedAuthenticationMechanism(CustomFormAuthenticationMechanismDefinition.class, beanClass);

        state.authenticationMechanismBeans.add(new CdiProducer<HttpAuthenticationMechanism>()
                .beanClass(beanClass)
                .scope(ApplicationScoped.class)
                .types(Object.class, HttpAuthenticationMechanism.class)
                .qualifiers(createQualifierAnnotationInstances(customFormAuthenticationMechanismDefinition.qualifiers()))
                .addToId(CustomFormAuthenticationMechanismDefinition.class)
                .addToId(beanClass)
                .create(e -> {
                    CustomFormAuthenticationMechanism authMethod = CdiUtils.getBeanReference(CustomFormAuthenticationMechanism.class);

                    authMethod.setLoginToContinue(
                        LoginToContinueAnnotationLiteral.eval(customFormAuthenticationMechanismDefinition.loginToContinue()));

                    return authMethod;
                }));
    }

    private void createJwtFormAuthenticationMechanismBean(ModuleState state, JwtAuthenticationMechanismDefinition jwtAuthenticationMechanismDefinition, Class<?> beanClass) {
        logActivatedAuthenticationMechanism(JwtAuthenticationMechanismDefinition.class, beanClass);

        // TODO: truly support multiple JWT configs

        var config = getJWTConfiguration(jwtAuthenticationMechanismDefinition);

        state.authenticationMechanismBeans.add(new CdiProducer<HttpAuthenticationMechanism>()
                .beanClass(beanClass)
                .scope(ApplicationScoped.class)
                .types(Object.class, HttpAuthenticationMechanism.class)
                .qualifiers(createQualifierAnnotationInstances(jwtAuthenticationMechanismDefinition.qualifiers()))
                .addToId(JwtAuthenticationMechanismDefinition.class)
                .addToId(beanClass)
                .create(e -> new JWTAuthenticationMechanism(config)));


        state.identityStoreBeans.add(new CdiProducer<IdentityStore>()
                .beanClass(beanClass)
                .scope(ApplicationScoped.class)
                .types(IdentityStore.class)
                .addToId(JWTIdentityStore.class)
                .addToId(beanClass)
                .create(e -> new JWTIdentityStore(config))
        );

    }

    private JWTConfiguration getJWTConfiguration(JwtAuthenticationMechanismDefinition mechanismDefinition) {
        // TODO: NO EXPRESSION LANGUAGE YET
        return new JWTConfiguration(
                // Authentication mechanism
                mechanismDefinition.configJwtTokenHeader(),
                mechanismDefinition.configJwtTokenCookie(),

                // Identity store
                mechanismDefinition.acceptedIssuer(),
                Arrays.asList(mechanismDefinition.allowedAudience()),
                mechanismDefinition.publicKey(),
                mechanismDefinition.publicKeyLocation(),
                mechanismDefinition.decryptKeyLocation(),
                mechanismDefinition.keyAlgorithm(),

                mechanismDefinition.tokenAge(),
                mechanismDefinition.clockSkew(),
                Duration.ofSeconds(mechanismDefinition.keyCacheTTL()),

                mechanismDefinition.enableNamespace(),
                mechanismDefinition.customNamespace(),
                mechanismDefinition.disableTypeVerification(),
                false);
    }

    /**
     * Collects all roles referenced via {@code @RolesAllowed} so they can be declared later. Roles are kept per module
     * so that a module only declares the roles it actually references.
     */
    public <X> void processManagedBean(@Observes ProcessManagedBean<X> in, BeanManager beanManager) {
        // JDK 8u60 quirk workaround (keep a local)
        final ProcessManagedBean<X> processManagedBean = in;

        // Session beans are handled elsewhere
        if (processManagedBean instanceof ProcessSessionBean<?>) {
            return;
        }

        AnnotatedType<?> annotatedBeanClass = processManagedBean.getAnnotatedBeanClass();

        ModuleState state = stateFor(annotatedBeanClass.getJavaClass());
        state.rememberModule(annotatedBeanClass.getJavaClass(), true);

        // Aggregate bean class + its methods, then pull roles via stream
        Stream.concat(
                Stream.of(annotatedBeanClass),
                annotatedBeanClass.getMethods()
                                  .stream())
              .map(rolesAllowed -> rolesAllowed.getAnnotation(RolesAllowed.class))
              .filter(Objects::nonNull)
              .map(RolesAllowed::value)
              .forEach(role -> addAll(state.rolesFromRolesAllowed, role));
    }


    public void afterBean(final @Observes AfterBeanDiscovery afterBeanDiscovery, BeanManager beanManager) {

       BeanDecorator decorator = SoteriaServiceProviders.getServiceProvider(BeanDecorator.class);
       WebXmlLoginConfig loginConfig = SoteriaServiceProviders.getServiceProvider(WebXmlLoginConfig.class);

       for (ModuleState state : moduleStates.values()) {
           Class<?> owningClass = state.representativeBeanClass;
           if (owningClass == null) {
               // Nothing local to route beans to; skip this (empty) module.
               continue;
           }

           for (Bean<IdentityStore> identityStoreBean : state.identityStoreBeans) {
               afterBeanDiscovery.addBean(decorator.decorateBean(identityStoreBean, IdentityStore.class, beanManager));
           }

           // web.xml <login-config> fallback. Applied only to application web modules - Soteria's own module (which
           // also forms a ModuleState from its infrastructure beans) must not get a synthetic mechanism, otherwise a
           // single WAR on a server where Soteria is a separate module would end up with two mechanisms. Note also that
           // WebXmlLoginConfig is not module aware, so in a multi web-module EAR this fallback is best-effort.
           if (state.applicationModule && state.authenticationMechanismBeans.isEmpty() && loginConfig.getAuthMethod() != null) {

               if ("basic".equalsIgnoreCase(loginConfig.getAuthMethod())) {
                   state.authenticationMechanismBeans.add(new CdiProducer<HttpAuthenticationMechanism>()
                       .beanClass(owningClass)
                       .scope(ApplicationScoped.class)
                       .types(Object.class, HttpAuthenticationMechanism.class, BasicAuthenticationMechanism.class)
                       .addToId(BasicAuthenticationMechanismDefinition.class)
                       .addToId(owningClass)
                       .create(e ->
                           new BasicAuthenticationMechanism(
                               new BasicAuthenticationMechanismDefinitionAnnotationLiteral(loginConfig.getRealmName()))));

                   state.httpAuthenticationMechanismFound = true;
               } else if ("form".equalsIgnoreCase(loginConfig.getAuthMethod())) {
                   state.authenticationMechanismBeans.add(new CdiProducer<HttpAuthenticationMechanism>()
                           .beanClass(owningClass)
                           .scope(ApplicationScoped.class)
                           .types(Object.class, HttpAuthenticationMechanism.class)
                           .addToId(FormAuthenticationMechanismDefinition.class)
                           .addToId(owningClass)
                           .create(e -> {
                               FormAuthenticationMechanism authMethod = CdiUtils.getBeanReference(FormAuthenticationMechanism.class);

                               authMethod.setLoginToContinue(
                                   new LoginToContinueAnnotationLiteral(
                                       loginConfig.getFormLoginPage(),
                                       true, null,
                                       loginConfig.getFormErrorPage())
                                   );

                               return authMethod;
                           }));
                   state.httpAuthenticationMechanismFound = true;
               }
           }

           for (Bean<HttpAuthenticationMechanism> authenticationMechanismBean : state.authenticationMechanismBeans) {
               afterBeanDiscovery.addBean(decorator.decorateBean(authenticationMechanismBean, HttpAuthenticationMechanism.class, beanManager));
           }

           if (state.isSecurityModule()) {
               afterBeanDiscovery.addBean(
                   decorator.decorateBean(
                       new CdiProducer<IdentityStoreHandler>()
                           .beanClass(owningClass)
                           .scope(ApplicationScoped.class)
                           .types(Object.class, IdentityStoreHandler.class)
                           .addToId(IdentityStoreHandler.class)
                           .addToId(owningClass)
                           .create(e -> {
                               DefaultIdentityStoreHandler defaultIdentityStoreHandler = new DefaultIdentityStoreHandler();
                               defaultIdentityStoreHandler.init();
                               return defaultIdentityStoreHandler;
                           }),
                       IdentityStoreHandler.class,
                       beanManager));

               afterBeanDiscovery.addBean(
                       decorator.decorateBean(
                           new CdiProducer<HttpAuthenticationMechanismHandler>()
                               .beanClass(owningClass)
                               .scope(ApplicationScoped.class)
                               .types(Object.class, HttpAuthenticationMechanismHandler.class)
                               .addToId(HttpAuthenticationMechanismHandler.class)
                               .addToId(owningClass)
                               .create(e -> {
                                   DefaultHttpAuthenticationMechanismHandler defaultHttpAuthenticationMechanismHandler = new DefaultHttpAuthenticationMechanismHandler();
                                   defaultHttpAuthenticationMechanismHandler.init();
                                   return defaultHttpAuthenticationMechanismHandler;
                               }),
                           HttpAuthenticationMechanismHandler.class,
                           beanManager));
           }
       }

       // OpenID definitions are handled globally (their consumers are registered once in the extension's home archive).
       for (Bean<?> openIdDefinitionBean : openIdDefinitionBeans) {
           afterBeanDiscovery.addBean(openIdDefinitionBean);
       }

       if (openIdDefinitionBeans.isEmpty()) {
           // Publish an empty definition to prevent injection errors. The helper components will not work, but this
           // avoids a definition error when no OpenID mechanism is configured. A single global null definition is
           // enough because the OpenID consumers are registered once.
           afterBeanDiscovery.addBean(new CdiProducer<OpenIdAuthenticationMechanismDefinition>()
                   .scope(Dependent.class)
                   .types(OpenIdAuthenticationMechanismDefinition.class)
                   .addToId("Null OpenId Definition")
                   .create(cc -> null));
       }
    }

    /**
     * @deprecated In an application with multiple bean archives (e.g. an EAR with several web modules) the answer is
     *             module specific. Query the web module's own {@link BeanManager} for {@link HttpAuthenticationMechanism}
     *             beans instead (as {@code SamRegistrationInstaller} does).
     */
    @Deprecated
    public boolean isHttpAuthenticationMechanismFound() {
        return moduleStates.values().stream().anyMatch(state -> state.httpAuthenticationMechanismFound);
    }

    /**
     * @deprecated Roles are collected per module; use {@link #getRolesFromRolesAllowed(BeanManager)} to obtain the roles
     *             relevant to a specific module.
     */
    @Deprecated
    public Set<String> getRolesFromRolesAllowed() {
        Set<String> roles = new HashSet<>();
        moduleStates.values().forEach(state -> roles.addAll(state.rolesFromRolesAllowed));
        return roles;
    }

    /**
     * Returns the {@code @RolesAllowed} roles collected in the modules visible from the given {@link BeanManager}.
     */
    public Set<String> getRolesFromRolesAllowed(BeanManager beanManager) {
        Set<String> roles = new HashSet<>();
        modulesVisibleFrom(beanManager).forEach(state -> roles.addAll(state.rolesFromRolesAllowed));
        return roles;
    }

    /**
     * Streams the per-module state for every module that is visible from the given {@link BeanManager}. Visibility is
     * probed via the module's representative bean class - a module's beans are only resolvable from a bean manager that
     * has access to that module's bean archive, which is exactly the isolation we rely on.
     */
    private Stream<ModuleState> modulesVisibleFrom(BeanManager beanManager) {
        return moduleStates.values().stream()
                .filter(state -> state.representativeBeanClass != null
                        && !beanManager.getBeans(state.representativeBeanClass, Any.Literal.INSTANCE).isEmpty());
    }

    private void logActivatedIdentityStore(Class<?> identityStoreClass, Class<?> beanClass) {
        LOGGER.log(Level.INFO, "Activating {0} identity store from {1} class", new Object[]{identityStoreClass.getName(), beanClass.getName()});
    }

    private void logActivatedAuthenticationMechanism(Class<?> authenticationMechanismClass, Class<?> beanClass) {
        LOGGER.log(Level.INFO, "Activating {0} authentication mechanism from {1} class", new Object[]{authenticationMechanismClass.getName(), beanClass.getName()});
    }

    private void checkForWrongUseOfInterceptors(Annotated annotated, Class<?> beanClass) {
        List<Class<? extends Annotation>> annotations = Arrays.asList(AutoApplySession.class, LoginToContinue.class, RememberMe.class);

        for (Class<? extends Annotation> annotation : annotations) {
            // Check if the class is not an interceptor, and is not a valid class to be intercepted.
            if (annotated.isAnnotationPresent(annotation)
                    && !annotated.isAnnotationPresent(jakarta.interceptor.Interceptor.class)
                    && !HttpAuthenticationMechanism.class.isAssignableFrom(beanClass)) {
                LOGGER.log(Level.WARNING, "Only classes implementing {0} may be annotated with {1}. {2} is annotated, but the interceptor won't take effect on it.", new Object[]{
                    HttpAuthenticationMechanism.class.getName(),
                    annotation.getName(),
                    beanClass.getName()});
            }
        }
    }

    private void validateOpenIdParametersFormat(OpenIdAuthenticationMechanismDefinition definition) {
        for (String extraParameter : definition.extraParameters()) {
            String[] parts = extraParameter.split("=");
            if (parts.length != 2) {
                throw new DefinitionException(
                        OpenIdAuthenticationMechanismDefinition.class.getSimpleName()
                                + ".extraParameters() value '" + extraParameter
                                + "' is not of the format key=value"
                );
            }
        }
    }
}
