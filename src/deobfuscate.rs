use regex::Regex;
use reqwest::Client;
use serde::{Deserialize, Serialize};

use crate::error::{DeobfError, Error, ExtractionError};
use crate::report::Reporter;

#[cfg(feature = "deobfuscator")]
mod deobf_data_impl {
    use super::*;

    use std::sync::Arc;

    use crate::report::{Level, Report, RustyPipeInfo};

    impl DeobfData {
        /// Extract deobfuscation data from the YouTube player script
        pub async fn extract(
            http: &Client,
            reporter: Option<&dyn Reporter>,
        ) -> Result<DeobfData, Error> {
            let js_url = get_player_js_url(http).await?;
            let player_js = Arc::new(get_response(http, &js_url).await?);
            tracing::debug!("downloaded player.js from {}", js_url);
            let sts = get_sts(&player_js)?;

            let res = rustypipe_deobfuscator::extract_deobf_fn(player_js.clone());

            if let Err(e) = &res
                && let Some(reporter) = reporter
            {
                let report = Report {
                    info: RustyPipeInfo::new(None, None),
                    level: Level::ERR,
                    operation: "extract_deobf",
                    error: Some(e.to_string()),
                    msgs: vec![],
                    deobf_js_url: None,
                    http_request: crate::report::HTTPRequest {
                        url: &js_url,
                        method: "GET",
                        req_header: None,
                        req_body: None,
                        status: 200,
                        resp_body: &player_js,
                    },
                };
                reporter.report(&report);
            }
            res.map(|script| DeobfData {
                js_url,
                script: Some(script),
                sts,
            })
            .map_err(|e| ExtractionError::from(DeobfError::from(e)).into())
        }
    }

    impl From<rustypipe_deobfuscator::error::DeobfExtractionError> for DeobfError {
        fn from(value: rustypipe_deobfuscator::error::DeobfExtractionError) -> Self {
            Self::Extraction(value.to_string().into())
        }
    }
    impl From<rustypipe_deobfuscator::error::DeobfuscationError> for DeobfError {
        fn from(value: rustypipe_deobfuscator::error::DeobfuscationError) -> Self {
            Self::Deobfuscation(value.to_string().into())
        }
    }
}

#[cfg(not(feature = "deobfuscator"))]
impl DeobfData {
    /// Extract dummy deobfuscation data (containing only URL and STS) from the YouTube player script
    ///
    /// The STS is required for making player requests, so we still need to fetch it even if the
    /// deobfuscator is disabled.
    pub async fn extract(
        http: &Client,
        _reporter: Option<&dyn Reporter>,
    ) -> Result<DeobfData, Error> {
        let js_url = get_player_js_url(http).await?;
        let player_js = get_response(http, &js_url).await?;
        tracing::debug!("downloaded player.js from {}", js_url);
        let sts = get_sts(&player_js)?;
        Ok(DeobfData {
            js_url,
            script: None,
            sts,
        })
    }
}

async fn get_player_js_url(http: &Client) -> Result<String, Error> {
    let resp = http
        .get("https://www.youtube.com/iframe_api")
        .send()
        .await?
        .error_for_status()?;
    let text = resp.text().await?;

    let player_hash_pattern =
        Regex::new(r"https:\\/\\/www\.youtube\.com\\/s\\/player\\/([a-z0-9]{8})\\/").unwrap();
    let player_hash =
        &player_hash_pattern
            .captures(&text)
            .ok_or(ExtractionError::Deobfuscation(DeobfError::Extraction(
                "player hash".into(),
            )))?[1];

    Ok(format!(
        "https://www.youtube.com/s/player/{player_hash}/player_ias.vflset/en_US/base.js"
    ))
}

async fn get_response(http: &Client, url: &str) -> Result<String, Error> {
    let resp = http.get(url).send().await?.error_for_status()?;
    Ok(resp.text().await?)
}

fn get_sts(player_js: &str) -> Result<String, ExtractionError> {
    let sts_pattern = Regex::new("signatureTimestamp[=:](\\d+)").unwrap();

    Ok(sts_pattern
        .captures(player_js)
        .ok_or(ExtractionError::Deobfuscation(DeobfError::Extraction(
            "sts not found".into(),
        )))?[1]
        .to_owned())
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct DeobfData {
    pub js_url: String,
    pub script: Option<String>,
    pub sts: String,
}

pub struct Deobfuscator {
    #[cfg(feature = "deobfuscator")]
    d: rustypipe_deobfuscator::Deobfuscator,
}

#[cfg(feature = "deobfuscator")]
impl Deobfuscator {
    pub const ENABLED: bool = true;

    /// Instantiate a new deobfuscator with the given data
    pub fn new(script: &str) -> Result<Self, DeobfError> {
        rustypipe_deobfuscator::Deobfuscator::new(script)
            .map(|d| Self { d })
            .map_err(DeobfError::from)
    }

    /// Deobfuscate the `s` parameter from the `signature_cipher` field
    pub fn deobfuscate_sig(&self, sig: &str) -> Result<String, DeobfError> {
        self.d.deobfuscate_sig(sig).map_err(DeobfError::from)
    }

    /// Deobfuscate the `n` stream URL parameter to circumvent throttling
    pub fn deobfuscate_nsig(&self, nsig: &str) -> Result<String, DeobfError> {
        self.d.deobfuscate_nsig(nsig).map_err(DeobfError::from)
    }
}

#[cfg(not(feature = "deobfuscator"))]
impl Deobfuscator {
    pub const ENABLED: bool = false;

    /// Instantiate a new deobfuscator with the given data
    pub fn new(_script: &str) -> Result<Self, DeobfError> {
        Ok(Self {})
    }

    /// Deobfuscate the `s` parameter from the `signature_cipher` field
    pub fn deobfuscate_sig(&self, _sig: &str) -> Result<String, DeobfError> {
        Err(DeobfError::Disabled)
    }

    /// Deobfuscate the `n` stream URL parameter to circumvent throttling
    pub fn deobfuscate_nsig(&self, _nsig: &str) -> Result<String, DeobfError> {
        Err(DeobfError::Disabled)
    }
}

#[cfg(all(test, feature = "deobfuscator"))]
mod tests {
    use std::path::PathBuf;

    use super::*;

    use crate::util::tests::TESTFILES;
    use path_macro::path;
    use reqwest::Client;
    use rstest::{fixture, rstest};
    use tracing_test::traced_test;

    use rustypipe_deobfuscator::Deobfuscator;

    const DEOBF_SCRIPT: &str = r#"var qB={w8:function(a){a.reverse()},
EC:function(a,b){var c=a[0];a[0]=a[b%a.length];a[b%a.length]=c},
Np:function(a,b){a.splice(0,b)}}; var Rva=function(a){a=a.split("");qB.Np(a,3);qB.w8(a,41);qB.EC(a,55);qB.Np(a,3);qB.w8(a,33);qB.Np(a,3);qB.EC(a,48);qB.EC(a,17);qB.EC(a,43);return a.join("")};var deobf_sig=Rva;

var Vo=function(a){var b=a.split(""),c=[function(d,e,f){var h=f.length;d.forEach(function(l,m,n){this.push(n[m]=f[(f.indexOf(l)-f.indexOf(this[m])+m+h--)%f.length])},e.split(""))},
928409064,-595856984,1403221911,653089124,-168714481,-1883008765,158931990,1346921902,361518508,1403221911,-362174697,-233641452,function(){for(var d=64,e=[];++d-e.length-32;){switch(d){case 91:d=44;continue;case 123:d=65;break;case 65:d-=18;continue;case 58:d=96;continue;case 46:d=95}e.push(String.fromCharCode(d))}return e},
b,158931990,791141857,-907319795,-1776185924,1595027902,-829736173,function(d,e){e=(e%d.length+d.length)%d.length;d.splice(0,1,d.splice(e,1,d[0])[0])},
-1274951142,function(){for(var d=64,e=[];++d-e.length-32;){switch(d){case 91:d=44;continue;case 123:d=65;break;case 65:d-=18;continue;case 58:d=96;continue;case 46:d=95}e.push(String.fromCharCode(d))}return e},
1758743891,function(d){d.reverse()},
-830417133,"AF43j",1942017693,function(d,e){e=(e%d.length+d.length)%d.length;d.splice(e,1)},
null,-959991459,-287691724,-1365731946,b,1250397544,-1883008765,-1912322658,b,1300441121,null,-1962382380,1954679120,function(d){for(var e=d.length;e;)d.push(d.splice(--e,1)[0])},
-985125467,function(d,e){for(e=(e%d.length+d.length)%d.length;e--;)d.unshift(d.pop())},
null,497372841,-1912651541,function(d,e){d.push(e)},
function(d,e){e=(e%d.length+d.length)%d.length;d.splice(-e).reverse().forEach(function(f){d.unshift(f)})},
function(d,e){e=(e%d.length+d.length)%d.length;var f=d[0];d[0]=d[e];d[e]=f}];
c[30]=c;c[40]=c;c[46]=c;try{c[43](c[34]),c[45](c[40],c[47]),c[46](c[51],c[33]),c[16](c[47],c[36]),c[38](c[31],c[49]),c[16](c[11],c[39]),c[0](c[11]),c[35](c[0],c[30]),c[35](c[4],c[17]),c[34](c[48],c[7],c[11]()),c[35](c[4],c[23]),c[35](c[4],c[9]),c[5](c[48],c[28]),c[36](c[46],c[16]),c[4](c[41],c[1]),c[4](c[16],c[28]),c[3](c[40],c[17]),c[9](c[8],c[23]),c[45](c[30],c[4]),c[50](c[3],c[28]),c[36](c[51],c[23]),c[14](c[0],c[24]),c[14](c[35],c[1]),c[20](c[51],c[41]),c[15](c[8],c[0]),c[31](c[35]),c[29](c[26]),
c[36](c[8],c[32]),c[20](c[25],c[10]),c[2](c[22],c[8]),c[32](c[20],c[16]),c[32](c[47],c[49]),c[1](c[44],c[28]),c[39](c[16]),c[32](c[42],c[22]),c[46](c[14],c[48]),c[26](c[29],c[10]),c[46](c[9],c[3]),c[32](c[45])}catch(d){return"enhanced_except_85UBjOr-_w8_"+a}return b.join("")};var deobf_nsig=Vo;"#;

    #[fixture]
    fn deobf() -> Deobfuscator {
        Deobfuscator::new(DEOBF_SCRIPT).unwrap()
    }

    #[rstest]
    fn t_deobfuscate_sig(deobf: Deobfuscator) {
        let dsig = deobf.deobfuscate_sig("GOqGOqGOq0QJ8wRAIgaryQHfplJ9xJSKFywyaSMHuuwZYsoMTAvRvfm51qIGECIA5061zWeyfMPX9hEl_U6f9J0tr7GTJMKyPf5XNrJb5fb5i").unwrap();
        assert_eq!(
            dsig,
            "AOq0QJ8wRAIgaryQHmplJ9xJSKFywyaSMHuuwZYsoMTfvRviG51qIGECIA5061zWeyfMPX9hEl_U6f9J0tr7GTJMKyPf5XNrJb5f"
        );
    }

    #[rstest]
    fn t_deobfuscate_nsig(deobf: Deobfuscator) {
        let res = deobf.deobfuscate_nsig("BI_n4PxQ22is-KKajKUW").unwrap();
        assert_eq!(res, "nrkec0fwgTWolw");
    }

    #[tokio::test]
    async fn t_get_player_js_url() {
        let client = Client::new();
        let url = get_player_js_url(&client).await.unwrap();
        assert!(url.starts_with("https://www.youtube.com/s/player"));
        assert_eq!(url.len(), 73);
    }

    async fn player_js_file(js_hash: &str) -> (String, PathBuf) {
        let url =
            format!("https://www.youtube.com/s/player/{js_hash}/player_ias.vflset/en_US/base.js");
        let mut js_path = path!(*TESTFILES / "deobf" / "player_js");
        std::fs::create_dir_all(&js_path).unwrap();
        js_path.push(format!("{js_hash}.js"));
        if !js_path.is_file() {
            let http = reqwest::Client::new();
            let res = http
                .get(&url)
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap();
            let content = res.text().await.unwrap();
            let js_path_tmp = js_path.with_extension("tmp");
            std::fs::write(&js_path_tmp, &content).unwrap();
            std::fs::rename(&js_path_tmp, &js_path).unwrap();
        }
        (url, js_path)
    }

    #[rstest]
    #[case::p_6ed0d907("6ed0d907", Some(("2aq0aqSyOoJXtK73m-uME_jv7-pT15gOFC02RFkGMqWpzEICs69VdbwQ0LDp1v7j8xx92efCJlYFYb1sUkkBSPOlPmXgIARw8JQ0qOAOAA", "AOq0QJ8wRAIgXmPlOPSBkkUs1bYFYlJCfe29xx8j7v1pDL2QwbdV96sCIEzpWqMGkFR20CFOg51Tp-7vj_EMu-m37KtXJoOySqa0")), None)]
    #[case::p_3bb1f723("3bb1f723", Some(("2aq0aqSyOoJXtK73m-uME_jv7-pT15gOFC02RFkGMqWpzEICs69VdbwQ0LDp1v7j8xx92efCJlYFYb1sUkkBSPOlPmXgIARw8JQ0qOAOAA", "MyOSJXtKI3m-uME_jv7-pT12gOFC02RFkGoqWpzE0Cs69VdbwQ0LDp1v7j8xx92efCJlYFYb1sUkkBSPOlPmXgIARw8JQ0qOAOAA")), Some(("gK15nzVyaXE9RsMP3z", "ZFFWFLPWx9DEgQ")))]
    #[case::p_2f1832d2("2f1832d2", Some(("2aq0aqSyOoJXtK73m-uME_jv7-pT15gOFC02RFkGMqWpzEICs69VdbwQ0LDp1v7j8xx92efCJlYFYb1sUkkBSPOlPmXgIARw8JQ0qOAOAA", "0QJ8wRAIgXmPlOPSBkkUs1bYFYlJCfe29xxAj7v1pDL0QwbdV96sCIEzpWqMGkFR20CFOg51Tp-7vj_EMu-m37KtXJ2OySqa0q")), Some(("YWt1qdbe8SAfkoPHW5d", "RrRjWQOJmBiP")))]
    #[case::p_643afba4("643afba4", Some(("2aq0aqSyOoJXtK73m-uME_jv7-pT15gOFC02RFkGMqWpzEICs69VdbwQ0LDp1v7j8xx92efCJlYFYb1sUkkBSPOlPmXgIARw8JQ0qOAOAA", "AAOAOq0QJ8wRAIgXmPlOPSBkkUs1bYFYlJCfe29xx8j7vgpDL0QwbdV06sCIEzpWqMGkFR20CFOS21Tp-7vj_EMu-m37KtXJoOy1")), Some(("N5uAlLqm0eg1GyHO", "dCBQOejdq5s-ww")))]
    #[case::p_363db69b("363db69b", Some(("2aq0aqSyOoJXtK73m-uME_jv7-pT15gOFC02RFkGMqWpzEICs69VdbwQ0LDp1v7j8xx92efCJlYFYb1sUkkBSPOlPmXgIARw8JQ0qOAOAA", "0aqSyOoJXtK73m-uME_jv7-pT15gOFC02RFkGMqWpz2ICs6EVdbwQ0LDp1v7j8xx92efCJlYFYb1sUkkBSPOlPmXgIARw8JQ0qOAOAA")), Some(("eWYu5d5YeY_4LyEDc", "XJQqf-N7Xra3gg")))]
    #[case::p_4fcd6e4a("4fcd6e4a", Some(("2aq0aqSyOoJXtK73m-uME_jv7-pT15gOFC02RFkGMqWpzEICs69VdbwQ0LDp1v7j8xx92efCJlYFYb1sUkkBSPOlPmXgIARw8JQ0qOAOAA", "wAOAOq0QJ8ARAIgXmPlOPSBkkUs1bYFYlJCfe29xx8q7v1pDL0QwbdV96sCIEzpWqMGkFR20CFOg51Tp-7vj_EMu-m37KtXJoOySqa0")), Some(("o_L251jm8yhZkWtBW", "lXoxI3XvToqn6A")))]
    #[case::p_20830619("20830619", Some(("2aq0aqSyOoJXtK73m-uME_jv7-pT15gOFC02RFkGMqWpzEICs69VdbwQ0LDp1v7j8xx92efCJlYFYb1sUkkBSPOlPmXgIARw8JQ0qOAOAA", "7AOq0QJ8wRAIgXmPlOPSBkkAs1bYFYlJCfe29xx8jOv1pDL0Q2bdV96sCIEzpWqMGkFR20CFOg51Tp-7vj_EMu-m37KtXJoOySqa0qaw")), Some(("ir9-V6cdbCiyKxhr", "9YE85kNjZiS4")))]
    #[case::p_8a8ac953("8a8ac953", Some(("2aq0aqSyOoJXtK73m-uME_jv7-pT15gOFC02RFkGMqWpzEICs69VdbwQ0LDp1v7j8xx92efCJlYFYb1sUkkBSPOlPmXgIARw8JQ0qOAOAA", "IAOAOq0QJ8wRAAgXmPlOPSBkkUs1bYFYlJCfe29xx8j7v1pDL0QwbdV96sCIEzpWqMGkFR20CFOg51Tp-7vj_E2u-m37KtXJoOySqa0")), Some(("MiBYeXx_vRREbiCCmh", "RtZYMVvmkE0JE")))]
    #[case::p_e12fbea4("e12fbea4", Some(("gN7a-hudCuAuPH6fByOk1_GNXN0yNMHShjZXS2VOgsEItAJz0tipeavEOmNdYN-wUtcEqD3bCXjc0iyKfAyZxCBGgIARwsSdQfJ2CJtt", "JC2JfQdSswRAIgGBCxZyAfKyi0cjXCb3DqEctUw-NYdNmOEvaepit0zJAtIEsgOV2SXZjhSHMNy0NXNG_1kOyBf6HPuAuCduh-a")), Some(("kM5r52fugSZRAKHfo3", "XkeRfXIPOkSwfg")))]
    #[case::p_010fbc8d("010fbc8d", Some(("gN7a-hudCuAuPH6fByOk1_GNXN0yNMHShjZXS2VOgsEItAJz0tipeavEOmNdYN-wUtcEqD3bCXjc0iyKfAyZxCBGgIARwsSdQfJ2CJtt", "ttJC2JfQdSswRAIgGBCxZyAfKyi0cjXCb3DqEctUw-NYdNmOEvaepit2zJAsIEggOVaSXZjhSHMNy0NXNG_1kOyBf6HPuAuCduh-")), Some(("0hlOAlqjFszVvF4Z", "R-H23bZGAsRFTg")))]
    #[case::p_5ec65609("5ec65609", Some(("AAJAJfQdSswRAIgNSN0GDUcHnCIXkKcF61yLBgDHiX1sUhOJdY4_GxunRYCIDeYNYP_16mQTPm5f1OVq3oV1ijUNYPjP4iUSMAjO9bZ", "AJfQdSswRAIgNSN0GDUcHnCIXkKcF61ZLBgDHiX1sUhOJdY4_GxunRYCIDyYNYP_16mQTPm5f1OVq3oV1ijUNYPjP4iUSMAjO9be")), Some(("6l5CTNx4AzIqH4MXM", "NupToduxHBew1g")))]
    #[case::p_7862ca1f("7862ca1f", None, Some(("X_LCxVDjAavgE5t", "yxJ1dM6iz5ogUg")))]
    #[case::p_9216d1f7("9216d1f7", None, Some(("SLp9F5bwjAdhE9F-", "gWnb9IK2DJ8Q1w")))]
    #[case::p_f8cb7a3b("f8cb7a3b", None, Some(("oBo2h5euWy6osrUt", "ivXHpm7qJjJN")))]
    #[case::p_2dfe380c("2dfe380c", None, Some(("oBo2h5euWy6osrUt", "3DIBbn3qdQ")))]
    #[case::p_f1ca6900("f1ca6900", None, Some(("cu3wyu6LQn2hse", "jvxetvmlI9AN9Q")))]
    #[case::p_8040e515("8040e515", None, Some(("wvOFaY-yjgDuIEg5", "HkfBFDHmgw4rsw")))]
    #[case::p_e06dea74("e06dea74", None, Some(("AiuodmaDDYw8d3y4bf", "ankd8eza2T6Qmw")))]
    #[case::p_5dd88d1d("5dd88d1d", None, Some(("kSxKFLeqzv_ZyHSAt", "n8gS8oRlHOxPFA")))]
    #[case::p_324f67b9("324f67b9", None, Some(("xdftNy7dh9QGnhW", "22qLGxrmX8F1rA")))]
    #[case::p_4c3f79c5("4c3f79c5", None, Some(("TDCstCG66tEAO5pR9o", "dbxNtZ14c-yWyw")))]
    #[case::p_c81bbb4a("c81bbb4a", None, Some(("gre3EcLurNY2vqp94", "Z9DfGxWP115WTg")))]
    #[case::p_1f7d5369("1f7d5369", None, Some(("batNX7sYqIJdkJ", "IhOkL_zxbkOZBw")))]
    #[case::p_009f1d77("009f1d77", None, Some(("5dwFHw8aFWQUQtffRq", "audescmLUzI3jw")))]
    #[case::p_dc0c6770("dc0c6770", None, Some(("5EHDMgYLV6HPGk_Mu-kk", "n9lUJLHbxUI0GQ")))]
    #[case::p_113ca41c("113ca41c", None, Some(("cgYl-tlYkhjT7A", "hI7BBr2zUgcmMg")))]
    #[case::p_c57c113c("c57c113c", None, Some(("M92UUMHa8PdvPd3wyM", "3hPqLJsiNZx7yA")))]
    #[case::p_5a3b6271("5a3b6271", None, Some(("B2j7f_UPT4rfje85Lu_e", "m5DmNymaGQ5RdQ")))]
    #[case::p_7a062b77("7a062b77", None, Some(("NRcE3y3mVtm_cV-W", "VbsCYUATvqlt5w")))]
    #[case::p_dac945fd("dac945fd", None, Some(("o8BkRxXhuYsBCWi6RplPdP", "3Lx32v_hmzTm6A")))]
    #[case::p_6f20102c("6f20102c", None, Some(("lE8DhoDmKqnmJJ", "pJTTX6XyJP2BYw")))]
    #[case::p_cfa9e7cb("cfa9e7cb", None, Some(("aCi3iElgd2kq0bxVbQ", "QX1y8jGb2IbZ0w")))]
    #[case::p_8c7583ff("8c7583ff", None, Some(("1wWCVpRR96eAmMI87L", "KSkWAVv1ZQxC3A")))]
    #[case::p_b7910ca8("b7910ca8", None, Some(("_hXMCwMt9qE310D", "LoZMgkkofRMCZQ")))]
    #[case::p_590f65a6("590f65a6", None, Some(("1tm7-g_A9zsI8_Lay_", "xI4Vem4Put_rOg")))]
    #[case::p_b22ef6e7("b22ef6e7", None, Some(("b6HcntHGkvBLk_FRf", "kNPW6A7FyP2l8A")))]
    #[case::p_3400486c("3400486c", None, Some(("lL46g3XifCKUZn1Xfw", "z767lhet6V2Skl")))]
    #[case::p_20dfca59("20dfca59", None, Some(("-fLCxedkAk4LUTK2", "O8kfRq1y1eyHGw")))]
    #[case::p_b12cc44b("b12cc44b", None, Some(("keLa5R2U00sR9SQK", "N1OGyujjEwMnLw")))]
    #[case::p_9c6dfc4a("9c6dfc4a", None, Some(("jbu7ylIosQHyJyJV", "uwI0ESiynAmhNg")))]
    #[case::p_e7567ecf("e7567ecf", None, Some(("Sy4aDGc0VpYRR9ew_", "5UPOT1VhoZxNLQ")))]
    #[case::p_d50f54ef("d50f54ef", None, Some(("Ha7507LzRmH3Utygtj", "XFTb2HoeOE5MHg")))]
    #[case::p_074a8365("074a8365", None, Some(("Ha7507LzRmH3Utygtj", "ufTsrE0IVYrkl8v")))]
    #[case::p_69f581a5("69f581a5", None, Some(("-qIP447rVlTTwaZjY", "KNcGOksBAvwqQg")))]
    #[case::p_59b252b9("59b252b9", None, Some(("D3XWVpYgwhLLKNK4AGX", "aZrQ1qWJ5yv5h")))]
    #[case::p_fc2a56a5("fc2a56a5", None, Some(("qTKWg_Il804jd2kAC", "OtUAm2W6gyzJjB9u")))]
    #[case::p_a74bf670("a74bf670", None, Some(("kM5r52fugSZRAKHfo3", "hQP7k1hA22OrNTnq")))]
    #[case::p_6275f73c("6275f73c", None, Some(("kM5r52fugSZRAKHfo3", "-I03XF0iyf6I_X0A")))]
    #[case::p_20c72c18("20c72c18", None, Some(("kM5r52fugSZRAKHfo3", "-I03XF0iyf6I_X0A")))]
    #[case::p_9fe2e06e("9fe2e06e", None, Some(("kM5r52fugSZRAKHfo3", "6r5ekNIiEMPutZy")))]
    #[case::p_680f8c75("680f8c75", None, Some(("kM5r52fugSZRAKHfo3", "0ml9caTwpa55Jf")))]
    #[case::p_14397202("14397202", None, Some(("kM5r52fugSZRAKHfo3", "ozZFAN21okDdJTa")))]
    #[case::p_5dcb2c1f("5dcb2c1f", None, Some(("kM5r52fugSZRAKHfo3", "p7iTbRZDYAF")))]
    #[case::p_a10d7fcc("a10d7fcc", None, Some(("kM5r52fugSZRAKHfo3", "9Zue7DDHJSD")))]
    #[case::p_8e20cb06("8e20cb06", None, Some(("kM5r52fugSZRAKHfo3", "5-4tTneTROTpMzba")))]
    #[case::p_ef259203("ef259203", None, Some(("rPqBC01nJpqhhi2iA2U", "hY7dbiKFT51UIA")))]
    // JSC
    #[case::p_74edf1a3("74edf1a3", Some(("NJAJEij0EwRgIhAI0KExTgjfPk-MPM9MAdzyyPRt=BM8-XO5tm5hlMCSVpAiEAv7eP3CURqZNSPow8BXXAoazVoXgeMP7gH9BdylHCwgw=gwzz", "NJAJEij0EwRgIhAI0KExTgjfPk-MPM9MAdzyyPRt=BM8-XO5tm5hzMCSVpAiEAv7eP3CURqZNSPow8BXXAoazVoXgeMP7gH9BdylHCwgw=gwzl")), Some(("IlLiA21ny7gqA2m4p37", "9nRTxrbM1f0yHg")))]
    #[case::p_901741ab("901741ab", Some(("NJAJEij0EwRgIhAI0KExTgjfPk-MPM9MAdzyyPRt=BM8-XO5tm5hlMCSVpAiEAv7eP3CURqZNSPow8BXXAoazVoXgeMP7gH9BdylHCwgw=gwzz", "wgwCHlydB9Hg7PMegXoVzaoAXXB8woPSNZqRUC3Pe7vAEiApVSCMlhwmt5ON-8MB=5RPyyzdAM9MPM-kPfjgTxEK0IAhIgRwE0jiEJA")), Some(("BQoJvGBkC2nj1ZZLK-", "UMPovvBZRh-sjb")))]
    #[case::p_e7573094("e7573094", Some(("NJAJEij0EwRgIhAI0KExTgjfPk-MPM9MAdzyyPRt=BM8-XO5tm5hlMCSVpAiEAv7eP3CURqZNSPow8BXXAoazVoXgeMP7gH9BdylHCwgw=gwzz", "yEij0EwRgIhAI0KExTgjfPk-MPM9MAdzyNPRt=BM8-XO5tm5hlMCSVNAiEAvpeP3CURqZJSPow8BXXAoazVoXgeMP7gH9BdylHCwgw=g")), Some(("IlLiA21ny7gqA2m4p37", "3KuQ3235dojTSjo4")))]
    #[case::p_9fcf08e8("9fcf08e8", None, Some(("4JRSxxN0E_fLVnxmd", "xhAoMP8xPcR5wg")))]
    #[case::p_21cd2156("21cd2156", None, Some(("16EF3jx-Mr_TLuGH", "OQJDc7IrlWCkfg")))]
    #[case::p_76ad2fe8("76ad2fe8", None, Some(("V8pdMGD0Sz_M0DRT", "rBnTGCWGFpwByA")))]
    #[case::p_631d3938("631d3938", None, Some(("KBx1qz7jMhxELa8c", "ttPvh7WIptsgSw")))]
    #[tokio::test]
    async fn sig_tests(
        #[case] js_hash: &str,
        #[case] sig: Option<(&str, &str)>,
        #[case] nsig: Option<(&str, &str)>,
    ) {
        let (_js_url, js_path) = player_js_file(js_hash).await;
        let player_js = std::fs::read_to_string(js_path).unwrap();
        let script = rustypipe_deobfuscator::extract_deobf_fn(player_js.into()).unwrap();
        let deobf = match Deobfuscator::new(&script) {
            Ok(deobf) => deobf,
            Err(e) => {
                println!("{}", script);
                panic!("could not build deobfuscator: {e}")
            }
        };

        if let Some((sig, expected)) = sig {
            let deobf_sig = match deobf.deobfuscate_sig(sig) {
                Ok(s) => s,
                Err(e) => {
                    println!("{}", script);
                    panic!("sig deobf error: {e}");
                }
            };
            assert_eq!(deobf_sig, expected, "sig");
        }

        if let Some((nsig, expected)) = nsig {
            let deobf_nsig = match deobf.deobfuscate_nsig(nsig) {
                Ok(s) => s,
                Err(e) => {
                    println!("{}", script);
                    panic!("nsig deobf error: {e}");
                }
            };
            assert_eq!(deobf_nsig, expected, "nsig");
        }
    }

    #[tokio::test]
    #[traced_test]
    async fn t_update() {
        let client = Client::new();
        let deobf_data = DeobfData::extract(&client, None).await.unwrap();
        let script = deobf_data.script.unwrap();
        println!("{}", script);
        let deobf = Deobfuscator::new(&script).unwrap();

        let deobf_sig = deobf.deobfuscate_sig("GOqGOqGOq0QJ8wRAIgaryQHfplJ9xJSKFywyaSMHuuwZYsoMTAvRvfm51qIGECIA5061zWeyfMPX9hEl_U6f9J0tr7GTJMKyPf5XNrJb5fb5i").unwrap();
        assert!(deobf_sig.len() >= 100);
        let deobf_nsig = deobf.deobfuscate_nsig("WHbZ-Nj2TSJxder").unwrap();
        assert!(deobf_nsig.len() >= 6);
    }
}
