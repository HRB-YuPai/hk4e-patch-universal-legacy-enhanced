pub static mut ENDPOINTS: Endpoints = Endpoints{ dispatch: None, sdk: None};
pub static mut CONFIG: AppConfig = AppConfig{
    usesRedirect: false,
    fileLogging: false,
    logLevel: None,
    sdkPublicKey: None,
    gcPublicKey: None,
    serverPublicKey: None,
};

pub struct Endpoints {
    pub dispatch: Option<String>,
    pub sdk: Option<String>,
}

pub struct AppConfig {
    pub usesRedirect: bool,
    pub fileLogging: bool,
    pub logLevel: Option<String>,
    pub sdkPublicKey: Option<String>,
    pub gcPublicKey: Option<String>,
    pub serverPublicKey: Option<Vec<u8>>,
}
