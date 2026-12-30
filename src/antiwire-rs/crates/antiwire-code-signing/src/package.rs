//! App packages, from the Microsoft Store or installed by hand.
//!
//! The files of a package need no signature of their own: they are listed in a catalog the
//! package brings. Its certificate names the publisher the way the package does, which for
//! most of the Store is an identifier Microsoft gave them, and their name is in the manifest.

use std::path::{Component, Path, PathBuf};

use crate::local_file::LocalFile;

/// The largest manifest that is read. They are a few thousand bytes, some a hundred thousand.
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;

/// A package installed on this computer.
pub(crate) struct AppPackage {
    root: PathBuf,
}

impl AppPackage {
    /// The package the file at `path` belongs to.
    ///
    /// Only the folder Windows itself installs packages to counts, which nobody else can write
    /// to: anywhere else, looking like a package would hide that a program is not signed.
    /// <https://learn.microsoft.com/windows/msix/desktop/desktop-to-uwp-behind-the-scenes>
    pub(crate) fn containing(path: &Path) -> Option<Self> {
        let folder = Path::new(&std::env::var_os("ProgramFiles")?).join("WindowsApps");
        let same = |one: Component<'_>, other: Component<'_>| {
            one.as_os_str().eq_ignore_ascii_case(other.as_os_str())
        };
        let mut inside = path.components();
        let in_folder = folder
            .components()
            .all(|part| inside.next().is_some_and(|own| same(own, part)));
        let package = inside.next()?;
        // What is left has to name a file in the package.
        (in_folder && inside.next().is_some()).then(|| Self {
            root: folder.join(package),
        })
    }

    /// Where a package keeps the catalog that lists its files.
    ///
    /// <https://learn.microsoft.com/windows/msix/overview>
    pub(crate) fn catalog(&self) -> PathBuf {
        self.root.join("AppxMetadata").join("CodeIntegrity.cat")
    }

    /// What the package calls its publisher. `None` when it cannot be read, or stands for a
    /// text in the package's resources.
    pub(crate) fn publisher_name(&self) -> Option<String> {
        let manifest = LocalFile::open(&self.root.join("AppxManifest.xml")).ok()?;
        publisher_name(&manifest.read_text(MAX_MANIFEST_BYTES)?)
    }
}

/// The `PublisherDisplayName` of a package's manifest, when it is a text and not a reference.
///
/// <https://learn.microsoft.com/uwp/schemas/appxpackage/uapmanifestschema/element-publisherdisplayname>
fn publisher_name(manifest: &str) -> Option<String> {
    let manifest = roxmltree::Document::parse(manifest).ok()?;
    let child = |node: roxmltree::Node<'_, '_>, name: &str| {
        node.children()
            .find(|child| child.is_element() && child.tag_name().name() == name)
            .map(|child| child.id())
    };
    let properties = manifest.get_node(child(manifest.root_element(), "Properties")?)?;
    let name = manifest.get_node(child(properties, "PublisherDisplayName")?)?;
    let name = name.text()?.trim();
    (!name.is_empty() && !name.starts_with("ms-resource:")).then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_folder_of_app_packages_holds_packaged_programs() {
        let programs = std::env::var("ProgramFiles").expect("ProgramFiles");
        let root = format!(r"{programs}\WindowsApps\Contoso.App_1.0");
        for (path, expected) in [
            (format!(r"{root}\App.exe"), Some(root.clone())),
            (format!(r"{root}\bin\App.exe"), Some(root.clone())),
            (
                format!(r"{root}\App.exe").to_lowercase(),
                Some(format!(r"{programs}\WindowsApps\contoso.app_1.0")),
            ),
            (root.clone(), None),
            (format!(r"{programs}\WindowsApps"), None),
            (format!(r"{programs}\Contoso\WindowsApps\App\App.exe"), None),
            (
                r"C:\Users\me\WindowsApps\Contoso.App_1.0\App.exe".to_owned(),
                None,
            ),
        ] {
            assert_eq!(
                AppPackage::containing(Path::new(&path)).map(|package| package.root),
                expected.map(PathBuf::from),
                "{path}"
            );
        }
    }

    #[test]
    fn a_publisher_is_named_by_the_manifest_unless_it_refers_elsewhere() {
        let manifest = |name: &str| {
            format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
  <Identity Name="Contoso.App" Publisher="CN=453637B3" Version="1.0.0.0" />
  <Properties>
    <DisplayName>App</DisplayName>
    <PublisherDisplayName>{name}</PublisherDisplayName>
  </Properties>
</Package>"#
            )
        };
        for (name, expected) in [
            ("Contoso &amp; Sons", Some("Contoso & Sons")),
            (" Contoso ", Some("Contoso")),
            ("ms-resource:PublisherDisplayName", None),
            ("", None),
        ] {
            assert_eq!(
                publisher_name(&manifest(name)).as_deref(),
                expected,
                "{name}"
            );
        }
        assert_eq!(publisher_name("<Package><Properties/></Package>"), None);
        assert_eq!(publisher_name("not a manifest"), None);
    }
}
