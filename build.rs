fn main() {
    topcoat::tailwind::BuildConfig::new()
        .input("frontend/styles/application.css")
        .render()
        .unwrap();
}
