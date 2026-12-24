fn main() {
    println!("cargo:rerun-if-changed=aftermark.ico");
    #[cfg(windows)]
    {
        let mut resource = winresource::WindowsResource::new();
        resource.set_icon("aftermark.ico");
        resource.set("ProductName", "Aftermark");
        resource.set("FileDescription", "Aftermark");
        resource.compile().expect("the icon can be embedded");
    }
}
