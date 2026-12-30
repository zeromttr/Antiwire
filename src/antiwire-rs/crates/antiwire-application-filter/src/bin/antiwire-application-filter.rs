//! The application that carries the system extension. Opening it turns the filter on.
//!
//! ```text
//! antiwire-application-filter [on|off]
//! ```
//!
//! macOS asks the user twice before the filter runs: to allow the extension, in System
//! Settings, and to let it filter the network.

#[cfg(target_os = "macos")]
fn main() -> std::process::ExitCode {
    switch::run()
}

#[cfg(not(target_os = "macos"))]
fn main() -> std::process::ExitCode {
    eprintln!("only macOS has system extensions");
    std::process::ExitCode::FAILURE
}

#[cfg(target_os = "macos")]
mod switch {
    use std::process::ExitCode;

    use antiwire_application_filter::EXTENSION_IDENTIFIER;
    use block2::RcBlock;
    use dispatch2::DispatchQueue;
    use objc2::rc::Retained;
    use objc2::runtime::{NSObject, NSObjectProtocol, ProtocolObject};
    use objc2::{AnyThread, DefinedClass, define_class, msg_send};
    use objc2_foundation::{NSError, NSString, ns_string};
    use objc2_network_extension::{NEFilterManager, NEFilterProviderConfiguration};
    use objc2_system_extensions::{
        OSSystemExtensionManager, OSSystemExtensionProperties, OSSystemExtensionReplacementAction,
        OSSystemExtensionRequest, OSSystemExtensionRequestDelegate, OSSystemExtensionRequestResult,
    };

    define_class!(
        // SAFETY: `NSObject` has no requirements for a subclass, and this one has no `Drop`.
        /// Goes on when macOS is done with the extension.
        #[unsafe(super(NSObject))]
        #[name = "AntiwireExtensionRequestDelegate"]
        #[ivars = bool]
        struct Delegate;

        unsafe impl NSObjectProtocol for Delegate {}

        /// <https://developer.apple.com/documentation/systemextensions/ossystemextensionrequestdelegate>
        unsafe impl OSSystemExtensionRequestDelegate for Delegate {
            #[unsafe(method(request:actionForReplacingExtension:withExtension:))]
            fn replace(
                &self,
                _request: &OSSystemExtensionRequest,
                _existing: &OSSystemExtensionProperties,
                _new: &OSSystemExtensionProperties,
            ) -> OSSystemExtensionReplacementAction {
                OSSystemExtensionReplacementAction::Replace
            }

            #[unsafe(method(requestNeedsUserApproval:))]
            fn needs_approval(&self, _request: &OSSystemExtensionRequest) {
                println!("Allow Antiwire Application Filter in System Settings to go on.");
            }

            #[unsafe(method(request:didFinishWithResult:))]
            fn finished(
                &self,
                _request: &OSSystemExtensionRequest,
                result: OSSystemExtensionRequestResult,
            ) {
                if result == OSSystemExtensionRequestResult::WillCompleteAfterReboot {
                    finish("Restart the computer to finish this.");
                } else if *self.ivars() {
                    enable_filter();
                } else {
                    finish("The application filter is off.");
                }
            }

            #[unsafe(method(request:didFailWithError:))]
            fn failed(&self, _request: &OSSystemExtensionRequest, error: &NSError) {
                fail("macOS refused the system extension", error);
            }
        }
    );

    impl Delegate {
        #[expect(unsafe_code, reason = "initializes an object")]
        fn new(turn_on: bool) -> Retained<Self> {
            let this = Self::alloc().set_ivars(turn_on);
            // SAFETY: `init` of `NSObject` takes nothing and returns the object.
            unsafe { msg_send![super(this), init] }
        }
    }

    pub(super) fn run() -> ExitCode {
        let arguments: Vec<_> = std::env::args().skip(1).collect();
        let turn_on = match arguments.iter().map(String::as_str).collect::<Vec<_>>()[..] {
            [] | ["on"] => true,
            ["off"] => false,
            _ => {
                eprintln!("usage: antiwire-application-filter [on|off]");
                return ExitCode::from(2);
            }
        };
        let delegate = Delegate::new(turn_on);
        if turn_on {
            submit(&delegate);
        } else {
            remove_filter(delegate.clone());
        }
        // Never returns, so the delegate stays.
        dispatch2::dispatch_main()
    }

    /// Asks macOS to turn the extension on or off. The extension has to be in the bundle of
    /// this application, and that in `/Applications`.
    ///
    /// <https://developer.apple.com/documentation/systemextensions/installing-system-extensions-and-drivers>
    #[expect(unsafe_code, reason = "submits a request to the system")]
    fn submit(delegate: &Delegate) {
        let extension = NSString::from_str(EXTENSION_IDENTIFIER);
        let queue = DispatchQueue::main();
        // SAFETY: the delegate's methods may run on any queue, the main one included. The
        // request holds its delegate weakly, and `run` keeps it for good.
        unsafe {
            let request = if *delegate.ivars() {
                OSSystemExtensionRequest::activationRequestForExtension_queue(&extension, queue)
            } else {
                OSSystemExtensionRequest::deactivationRequestForExtension_queue(&extension, queue)
            };
            request.setDelegate(Some(ProtocolObject::from_ref(delegate)));
            OSSystemExtensionManager::sharedManager().submitRequest(&request);
        }
    }

    /// Has macOS show connections to the extension.
    ///
    /// <https://developer.apple.com/documentation/networkextension/nefiltermanager>
    #[expect(
        unsafe_code,
        reason = "changes the filter configuration of this application"
    )]
    fn enable_filter() {
        // SAFETY: the configuration is loaded before it is changed and saved, as documented.
        // The manager lives as long as the process, and copies the blocks.
        unsafe {
            let manager = NEFilterManager::sharedManager();
            manager.loadFromPreferencesWithCompletionHandler(&RcBlock::new(
                |error: *mut NSError| {
                    if let Some(error) = error.as_ref() {
                        fail("the filter's settings could not be read", error);
                    }
                    let manager = NEFilterManager::sharedManager();
                    let configuration = NEFilterProviderConfiguration::new();
                    configuration.setFilterSockets(true);
                    manager.setProviderConfiguration(Some(&configuration));
                    manager
                        .setLocalizedDescription(Some(ns_string!("Antiwire Application Filter")));
                    manager.setEnabled(true);
                    manager.saveToPreferencesWithCompletionHandler(&RcBlock::new(
                        |error: *mut NSError| match error.as_ref() {
                            Some(error) => fail("the filter could not be turned on", error),
                            None => finish("The application filter is on."),
                        },
                    ));
                },
            ));
        }
    }

    /// Forgets the filter, and then turns the extension off.
    #[expect(
        unsafe_code,
        reason = "removes the filter configuration of this application"
    )]
    fn remove_filter(delegate: Retained<Delegate>) {
        // SAFETY: as in `enable_filter`.
        unsafe {
            let manager = NEFilterManager::sharedManager();
            manager.loadFromPreferencesWithCompletionHandler(&RcBlock::new(
                move |_: *mut NSError| {
                    let delegate = delegate.clone();
                    // There may be none, and the extension is to go either way.
                    let removed = RcBlock::new(move |_: *mut NSError| submit(&delegate));
                    NEFilterManager::sharedManager()
                        .removeFromPreferencesWithCompletionHandler(&removed);
                },
            ));
        }
    }

    fn finish(message: &str) -> ! {
        println!("{message}");
        std::process::exit(0)
    }

    fn fail(what: &str, error: &NSError) -> ! {
        eprintln!("{what}: {}", error.localizedDescription());
        std::process::exit(1)
    }
}
