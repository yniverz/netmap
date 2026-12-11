package geo

// City is a place on the map.
type City struct {
	Name    string  `json:"city"`
	Country string  `json:"country"` // ISO 3166-1 alpha-2
	Lat     float64 `json:"lat"`
	Lon     float64 `json:"lon"`
}

// cityList: cities with internet exchanges, carrier hubs and data centres, each with the codes routers are named
// after: IATA airport codes, carriers' own abbreviations (ffm, frf) and spelled-out names. Codes are matched against
// whole tokens of a router's reverse-DNS name (digits stripped), so a code here must not be a word routers use for
// something else (cr, bb, core, edge, link …): keep codes at three letters or more and leave out ambiguous ones.
var cityList = []struct {
	City
	Codes []string
}{
	// Germany
	{City{"Frankfurt", "DE", 50.1109, 8.6821}, []string{"fra", "ffm", "frf", "fkt", "frankfurt", "frankfurtammain"}},
	{City{"Munich", "DE", 48.1351, 11.5820}, []string{"muc", "munich", "muenchen", "munchen"}},
	{City{"Berlin", "DE", 52.5200, 13.4050}, []string{"ber", "txl", "sxf", "berlin"}},
	{City{"Hamburg", "DE", 53.5511, 9.9937}, []string{"ham", "hamburg"}},
	{City{"Düsseldorf", "DE", 51.2277, 6.7735}, []string{"dus", "dusseldorf", "duesseldorf"}},
	{City{"Cologne", "DE", 50.9375, 6.9603}, []string{"cgn", "cologne", "koeln", "koln"}},
	{City{"Stuttgart", "DE", 48.7758, 9.1829}, []string{"str", "stuttgart"}},
	{City{"Nuremberg", "DE", 49.4521, 11.0767}, []string{"nue", "nuremberg", "nuernberg", "nurnberg"}},
	{City{"Leipzig", "DE", 51.3397, 12.3731}, []string{"lej", "leipzig"}},
	{City{"Hanover", "DE", 52.3759, 9.7320}, []string{"haj", "hannover", "hanover"}},
	{City{"Bremen", "DE", 53.0793, 8.8017}, []string{"bre", "bremen"}},
	{City{"Dortmund", "DE", 51.5136, 7.4653}, []string{"dtm", "dortmund"}},
	{City{"Karlsruhe", "DE", 49.0069, 8.4037}, []string{"karlsruhe"}},
	{City{"Mannheim", "DE", 49.4875, 8.4660}, []string{"mannheim"}},
	{City{"Dresden", "DE", 51.0504, 13.7373}, []string{"drs", "dresden"}},
	{City{"Essen", "DE", 51.4556, 7.0116}, []string{"essen"}},
	{City{"Kiel", "DE", 54.3233, 10.1228}, []string{"kiel"}},
	{City{"Freiburg", "DE", 47.9990, 7.8421}, []string{"freiburg"}},
	{City{"Augsburg", "DE", 48.3705, 10.8978}, []string{"augsburg"}},
	{City{"Kassel", "DE", 51.3127, 9.4797}, []string{"kassel"}},
	{City{"Erfurt", "DE", 50.9848, 11.0299}, []string{"erf", "erfurt"}},
	{City{"Münster", "DE", 51.9607, 7.6261}, []string{"fmo", "muenster", "munster"}},
	{City{"Saarbrücken", "DE", 49.2402, 6.9969}, []string{"scn", "saarbruecken", "saarbrucken"}},
	// Netherlands, Belgium, Luxembourg
	{City{"Amsterdam", "NL", 52.3676, 4.9041}, []string{"ams", "amsterdam", "amsix"}},
	{City{"Rotterdam", "NL", 51.9244, 4.4777}, []string{"rtm", "rotterdam"}},
	{City{"Brussels", "BE", 50.8503, 4.3517}, []string{"bru", "brussels", "bruxelles", "brussel"}},
	{City{"Luxembourg", "LU", 49.6116, 6.1319}, []string{"lux", "luxembourg"}},
	// UK, Ireland
	{City{"London", "GB", 51.5074, -0.1278}, []string{"lon", "ldn", "lhr", "lnd", "london", "linx"}},
	{City{"Manchester", "GB", 53.4808, -2.2426}, []string{"manchester"}},
	{City{"Dublin", "IE", 53.3498, -6.2603}, []string{"dub", "dublin"}},
	// France, Iberia, Italy
	{City{"Paris", "FR", 48.8566, 2.3522}, []string{"par", "cdg", "paris"}},
	{City{"Marseille", "FR", 43.2965, 5.3698}, []string{"mrs", "marseille"}},
	{City{"Lyon", "FR", 45.7640, 4.8357}, []string{"lys", "lyon"}},
	{City{"Strasbourg", "FR", 48.5734, 7.7521}, []string{"sxb", "strasbourg"}},
	{City{"Madrid", "ES", 40.4168, -3.7038}, []string{"mad", "madrid"}},
	{City{"Barcelona", "ES", 41.3874, 2.1686}, []string{"bcn", "barcelona"}},
	{City{"Lisbon", "PT", 38.7223, -9.1393}, []string{"lis", "lisbon", "lisboa"}},
	{City{"Milan", "IT", 45.4642, 9.1900}, []string{"mil", "mxp", "lin", "milan", "milano"}},
	{City{"Rome", "IT", 41.9028, 12.4964}, []string{"fco", "rome", "roma"}},
	{City{"Palermo", "IT", 38.1157, 13.3615}, []string{"pmo", "palermo"}},
	// Switzerland, Austria
	{City{"Zurich", "CH", 47.3769, 8.5417}, []string{"zrh", "zurich", "zuerich"}},
	{City{"Geneva", "CH", 46.2044, 6.1432}, []string{"gva", "geneva", "geneve"}},
	{City{"Basel", "CH", 47.5596, 7.5886}, []string{"bsl", "basel"}},
	{City{"Vienna", "AT", 48.2082, 16.3738}, []string{"vie", "vienna", "wien"}},
	{City{"Graz", "AT", 47.0707, 15.4395}, []string{"grz", "graz"}},
	{City{"Linz", "AT", 48.3069, 14.2858}, []string{"lnz", "linz"}},
	{City{"Salzburg", "AT", 47.8095, 13.0550}, []string{"szg", "salzburg"}},
	{City{"Innsbruck", "AT", 47.2692, 11.4041}, []string{"inn", "innsbruck"}},
	// Nordics, Baltics
	{City{"Copenhagen", "DK", 55.6761, 12.5683}, []string{"cph", "copenhagen", "kobenhavn"}},
	{City{"Stockholm", "SE", 59.3293, 18.0686}, []string{"sto", "sth", "arn", "stockholm"}},
	{City{"Oslo", "NO", 59.9139, 10.7522}, []string{"osl", "oslo"}},
	{City{"Helsinki", "FI", 60.1699, 24.9384}, []string{"hel", "helsinki"}},
	{City{"Riga", "LV", 56.9496, 24.1052}, []string{"rix", "riga"}},
	{City{"Tallinn", "EE", 59.4370, 24.7536}, []string{"tll", "tallinn"}},
	{City{"Vilnius", "LT", 54.6872, 25.2797}, []string{"vno", "vilnius"}},
	// Central and Eastern Europe
	{City{"Prague", "CZ", 50.0755, 14.4378}, []string{"prg", "prague", "praha"}},
	{City{"Warsaw", "PL", 52.2297, 21.0122}, []string{"waw", "warsaw", "warszawa"}},
	{City{"Budapest", "HU", 47.4979, 19.0402}, []string{"bud", "budapest"}},
	{City{"Bratislava", "SK", 48.1486, 17.1077}, []string{"bts", "bratislava"}},
	{City{"Bucharest", "RO", 44.4268, 26.1025}, []string{"buh", "otp", "bucharest", "bucuresti"}},
	{City{"Sofia", "BG", 42.6977, 23.3219}, []string{"sof", "sofia"}},
	{City{"Zagreb", "HR", 45.8150, 15.9819}, []string{"zag", "zagreb"}},
	{City{"Ljubljana", "SI", 46.0569, 14.5058}, []string{"lju", "ljubljana"}},
	{City{"Belgrade", "RS", 44.7866, 20.4489}, []string{"beg", "belgrade", "beograd"}},
	{City{"Athens", "GR", 37.9838, 23.7275}, []string{"ath", "athens"}},
	{City{"Istanbul", "TR", 41.0082, 28.9784}, []string{"ist", "istanbul"}},
	{City{"Kyiv", "UA", 50.4501, 30.5234}, []string{"kbp", "iev", "kyiv", "kiev"}},
	// elsewhere: the big hubs routes may end up in
	{City{"Ashburn", "US", 39.0438, -77.4874}, []string{"iad", "ash", "ashburn"}},
	{City{"New York", "US", 40.7128, -74.0060}, []string{"nyc", "jfk", "nyk", "newyork"}},
	{City{"Chicago", "US", 41.8781, -87.6298}, []string{"chi", "ord", "chicago"}},
	{City{"Dallas", "US", 32.7767, -96.7970}, []string{"dfw", "dal", "dallas"}},
	{City{"Atlanta", "US", 33.7490, -84.3880}, []string{"atl", "atlanta"}},
	{City{"Miami", "US", 25.7617, -80.1918}, []string{"mia", "miami"}},
	{City{"Los Angeles", "US", 34.0522, -118.2437}, []string{"lax", "losangeles"}},
	{City{"San Jose", "US", 37.3382, -121.8863}, []string{"sjc", "sanjose"}},
	{City{"Seattle", "US", 47.6062, -122.3321}, []string{"sea", "seattle"}},
	{City{"Toronto", "CA", 43.6532, -79.3832}, []string{"yyz", "tor", "toronto"}},
	{City{"Singapore", "SG", 1.3521, 103.8198}, []string{"sin", "singapore"}},
	{City{"Hong Kong", "HK", 22.3193, 114.1694}, []string{"hkg", "hongkong"}},
	{City{"Tokyo", "JP", 35.6762, 139.6503}, []string{"nrt", "hnd", "tyo", "tokyo"}},
	{City{"Sydney", "AU", -33.8688, 151.2093}, []string{"syd", "sydney"}},
	{City{"Dubai", "AE", 25.2048, 55.2708}, []string{"dxb", "dubai"}},
	{City{"Johannesburg", "ZA", -26.2041, 28.0473}, []string{"jnb", "johannesburg"}},
	{City{"São Paulo", "BR", -23.5505, -46.6333}, []string{"gru", "saopaulo"}},
}

var codes = func() map[string]City {
	m := map[string]City{}
	for _, c := range cityList {
		for _, k := range c.Codes {
			if _, dup := m[k]; dup {
				panic("geo: code used twice: " + k)
			}
			m[k] = c.City
		}
	}
	return m
}()

// Lookup finds a city by code or name ("fra", "Frankfurt", "São Paulo"); case, spaces, dashes and accents don't
// matter.
func Lookup(s string) (City, bool) {
	c, ok := codes[fold(s)]
	return c, ok
}

// fold: lower case, letters and digits only, umlauts and accents as their base letters ("Düsseldorf" ->
// "dusseldorf"; the "ue" spelling is a code of its own).
func fold(s string) string {
	b := make([]rune, 0, len(s))
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b = append(b, r)
		case r >= 'A' && r <= 'Z':
			b = append(b, r+'a'-'A')
		default:
			if base, ok := accents[r]; ok {
				b = append(b, base)
			}
		}
	}
	return string(b)
}

var accents = map[rune]rune{'ä': 'a', 'ö': 'o', 'ü': 'u', 'Ä': 'a', 'Ö': 'o', 'Ü': 'u', 'ß': 's', 'é': 'e', 'è': 'e',
	'ê': 'e', 'á': 'a', 'à': 'a', 'â': 'a', 'ã': 'a', 'ó': 'o', 'ô': 'o', 'í': 'i', 'ú': 'u', 'ç': 'c', 'ñ': 'n', 'ø': 'o', 'å': 'a'}
