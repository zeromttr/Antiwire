//! The system extension: macOS shows it each connection, and it drops those of blocked
//! programs.
//!
//! <https://developer.apple.com/documentation/networkextension/content-filter-providers>

#[cfg(target_os = "macos")]
fn main() {
    provider::run()
}

#[cfg(not(target_os = "macos"))]
fn main() -> std::process::ExitCode {
    eprintln!("only macOS has system extensions");
    std::process::ExitCode::FAILURE
}

#[cfg(target_os = "macos")]
mod provider {
    use std::ffi::c_void;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::LazyLock;

    use antiwire_application_filter::Filter;
    use block2::DynBlock;
    use objc2::rc::Retained;
    use objc2::runtime::NSObjectProtocol;
    use objc2::{ClassType, define_class, sel};
    use objc2_foundation::{NSData, NSError, ns_string};
    use objc2_network_extension::{
        NEFilterDataProvider, NEFilterFlow, NEFilterNewFlowVerdict, NEProvider,
        NEProviderStopReason, NETrafficDirection,
    };

    static FILTER: LazyLock<Filter> = LazyLock::new(Filter::default);

    define_class!(
        // SAFETY: `NEFilterDataProvider` is made to be subclassed, with the methods below to
        // override, and this class has no `Drop`.
        /// The class `Info.plist` names under `NEProviderClasses`.
        #[unsafe(super(NEFilterDataProvider))]
        #[name = "AntiwireFilterDataProvider"]
        struct Provider;

        impl Provider {
            /// <https://developer.apple.com/documentation/networkextension/nefilterprovider/startfilter(completionhandler:)>
            #[unsafe(method(startFilterWithCompletionHandler:))]
            fn start_filter(&self, done: &DynBlock<dyn Fn(*mut NSError)>) {
                match FILTER.start() {
                    Ok(()) => done.call((std::ptr::null_mut(),)),
                    Err(error) => {
                        let code = error.raw_os_error().unwrap_or(-1);
                        let domain = ns_string!("com.antiwire.application-filter");
                        let error = NSError::new(code as isize, domain);
                        done.call((Retained::as_ptr(&error).cast_mut(),));
                    }
                }
            }

            /// <https://developer.apple.com/documentation/networkextension/nefilterprovider/stopfilter(with:completionhandler:)>
            #[unsafe(method(stopFilterWithReason:completionHandler:))]
            fn stop_filter(&self, _reason: NEProviderStopReason, done: &DynBlock<dyn Fn()>) {
                FILTER.stop();
                done.call(());
            }

            /// macOS asks about every connection but those over loopback, which it allows unless
            /// a rule says otherwise.
            ///
            /// <https://developer.apple.com/documentation/networkextension/nefilterdataprovider/handlenewflow(_:)>
            #[unsafe(method_id(handleNewFlow:))]
            fn handle_new_flow(&self, flow: &NEFilterFlow) -> Retained<NEFilterNewFlowVerdict> {
                // A panic must not reach the framework.
                let blocked = catch_unwind(AssertUnwindSafe(|| is_blocked(flow)));
                verdict(blocked.unwrap_or(false))
            }
        }
    );

    #[expect(unsafe_code, reason = "makes a verdict of the framework")]
    fn verdict(blocked: bool) -> Retained<NEFilterNewFlowVerdict> {
        // SAFETY: class methods without parameters, which return a new object.
        unsafe {
            if blocked {
                NEFilterNewFlowVerdict::dropVerdict()
            } else {
                NEFilterNewFlowVerdict::allowVerdict()
            }
        }
    }

    #[expect(unsafe_code, reason = "reads properties of the flow")]
    fn is_blocked(flow: &NEFilterFlow) -> bool {
        // SAFETY: a property of the flow the framework passed.
        let outbound = unsafe { flow.direction() } != NETrafficDirection::Inbound;
        FILTER.blocks(outbound, || {
            // SAFETY: as above.
            let application = unsafe { flow.sourceAppAuditToken() };
            // The process is another one when the system connects for the application. Only
            // macOS 13 and later tell.
            let process = flow
                .respondsToSelector(sel!(sourceProcessAuditToken))
                // SAFETY: as above, and the flow has the property.
                .then(|| unsafe { flow.sourceProcessAuditToken() })
                .flatten();
            [application, process]
                .into_iter()
                .flatten()
                .filter_map(|token| program(&token))
                .collect()
        })
    }

    /// `audit_token_t` in `bsm/audit.h` of the macOS SDK.
    #[repr(C)]
    struct AuditToken([u32; 8]);

    #[expect(unsafe_code, reason = "declares a function that libc lacks")]
    unsafe extern "C" {
        /// `libproc.h` in the macOS SDK declares it, for macOS 11 and later. Apple documents it
        /// nowhere else.
        fn proc_pidpath_audittoken(token: *mut AuditToken, buffer: *mut c_void, size: u32) -> i32;
    }

    /// The path of the executable that the process of `token` runs, as the daemon knows it.
    ///
    /// The kernel compares the version of the process ID in the token, so a process that took
    /// over the ID is not mistaken for the one that opened the connection.
    #[expect(unsafe_code, reason = "calls proc_pidpath_audittoken")]
    fn program(token: &NSData) -> Option<String> {
        const SIZE: usize = 4 * 1024;
        const _: () = assert!(SIZE == libc::PROC_PIDPATHINFO_MAXSIZE as usize);
        let size = u32::try_from(SIZE).ok()?;
        let token = token.to_vec();
        let (words, []) = token.as_chunks::<4>() else {
            return None;
        };
        let words = words.iter().map(|word| u32::from_ne_bytes(*word));
        let mut token = AuditToken(words.collect::<Vec<_>>().try_into().ok()?);
        let mut path = vec![0_u8; SIZE];
        // SAFETY: the token is as long as the header says, and the buffer as long as the size
        // passed, which is the largest the function takes. It writes no more than that.
        let length =
            unsafe { proc_pidpath_audittoken(&raw mut token, path.as_mut_ptr().cast(), size) };
        let length = usize::try_from(length).ok().filter(|&length| length > 0)?;
        path.truncate(length);
        String::from_utf8(path).ok()
    }

    /// Never returns: the framework makes the provider when the filter is turned on.
    #[expect(
        unsafe_code,
        reason = "starts the framework's side of a system extension"
    )]
    pub(super) fn run() -> ! {
        objc2::rc::autoreleasepool(|_| {
            // Registers the class, which the framework looks up by its name.
            let _ = Provider::class();
            // SAFETY: called once and first, as the documentation asks for.
            // <https://developer.apple.com/documentation/networkextension/neprovider/startsystemextensionmode()>
            unsafe { NEProvider::startSystemExtensionMode() };
        });
        dispatch2::dispatch_main()
    }
}
