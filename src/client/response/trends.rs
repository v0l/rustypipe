use serde::Deserialize;

use super::{Tab, TwoColumnBrowseResults, video_item::YouTubeListRendererWrap};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Trending {
    pub contents: Contents,
}

type Contents = TwoColumnBrowseResults<Tab<YouTubeListRendererWrap>>;
