use serde::Deserialize;

use super::{Tab, TwoColumnBrowseResults, video_item::YouTubeListRendererWrap};

#[derive(Debug, Deserialize)]
pub(crate) struct History {
    pub contents: TwoColumnBrowseResults<Tab<YouTubeListRendererWrap>>,
}
