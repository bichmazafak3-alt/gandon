package config

import "time"

// Config keeps runtime settings for the local circumvention proxy.
type Config struct {
	ListenAddr           string
	DoHProvider          string
	DoHTimeout           time.Duration
	BlacklistRefresh     time.Duration
	ScanTimeout          time.Duration
	RequestSplitPoints   []int
	HostCaseAlternation  bool
	DiscordVoiceEndpoint string
	AltCandidates        []string
	SeedDomains          []string
}

func Default() Config {
	return Config{
		ListenAddr:           "127.0.0.1:8080",
		DoHProvider:          "cloudflare",
		DoHTimeout:           4 * time.Second,
		BlacklistRefresh:     30 * time.Minute,
		ScanTimeout:          1500 * time.Millisecond,
		RequestSplitPoints:   []int{2, 5, 9},
		HostCaseAlternation:  true,
		DiscordVoiceEndpoint: "162.159.128.233:443",
		AltCandidates: []string{
			"1.1.1.1:443",
			"8.8.8.8:443",
			"discord.com:443",
			"discord.gg:443",
			"cdn.discordapp.com:443",
		},
		SeedDomains: []string{
			// Core resources/social.
			"discord.com", "discordapp.com", "discord.gg",
			"youtube.com", "googlevideo.com", "ytimg.com",
			"instagram.com", "facebook.com", "fbcdn.net",
			"twitter.com", "x.com", "twimg.com",
			// IT resources.
			"github.com", "gist.github.com", "githubusercontent.com",
			"openai.com", "chatgpt.com", "oaistatic.com",
			"medium.com", "notion.so",
			"docker.com", "hub.docker.com", "docker.io",
			// Popular game ecosystems and launchers.
			"steampowered.com", "steamcommunity.com", "steamstatic.com",
			"epicgames.com", "unrealengine.com", "cdn.epicgames.com",
			"riotgames.com", "leagueoflegends.com", "valorant.com",
			"battle.net", "blizzard.com", "wowhead.com",
			"ea.com", "origin.com", "easports.com",
			"ubisoft.com", "uplay.com",
			"playstation.com", "store.playstation.com",
			"xbox.com", "gamepass.com",
			"nintendo.com", "nintendo.net",
			"genshin.hoyoverse.com", "hoyolab.com",
			"warframe.com", "pathofexile.com",
			"minecraft.net", "mojang.com",
			"roblox.com", "cdn.roblox.com",
			"twitch.tv", "ttvnw.net",
		},
	}
}
