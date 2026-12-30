use super::*;

#[test]
fn a_file_is_found_from_the_folder_of_its_process() {
    let at = |file: &str, directory: Option<&str>| located(file, || directory.map(PathBuf::from));
    let (folder, up) = if cfg!(windows) {
        (r"C:\work\app", r"C:\work\x.js")
    } else {
        ("/work/app", "/work/x.js")
    };
    let inside = Path::new(folder).join("src").join("x.js");
    let inside = inside.to_str().expect("text");
    assert_eq!(at("./src/x.js", Some(folder)), inside);
    assert_eq!(at("../x.js", Some(folder)), up);
    assert_eq!(at(".", Some(folder)), folder);
    assert_eq!(at(up, Some(folder)), up);
    assert_eq!(at("x.js", None), "x.js", "as far as it is known");
    assert_eq!(at("/c/x.sh", None), "/c/x.sh");
    assert_eq!(
        at("https://user:hunter2@a.test/b/x.ts?token=hunter2#c", None),
        "https://a.test/b/x.ts"
    );
}

#[test]
fn a_script_with_no_name_is_none_and_names_are_kept_short() {
    let named = |given| named("node", given, || None).map(|script| script.name);
    assert_eq!(named(Given::File(" ".to_owned())), None);
    assert_eq!(named(Given::File(".".to_owned())), None);
    assert_eq!(named(Given::Task("\u{1}".to_owned())), None);
    assert_eq!(
        named(Given::Task("d\nev".to_owned())).as_deref(),
        Some("dev")
    );
    let long = "x".repeat(sanitize::MAX_NAME_CHARS + 1);
    assert_eq!(
        named(Given::Module(long)).map(|name| name.len()),
        Some(sanitize::MAX_NAME_CHARS)
    );
    assert_eq!(
        named(Given::Package("git+https://t0ken@a.test/x".to_owned())).as_deref(),
        Some("git+https://a.test/x")
    );
}
