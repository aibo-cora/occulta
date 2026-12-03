//
//  ShareRecipientRow.swift
//  Occulta
//
//  The rows of the share-recipient picker: an avatar, a name, and for a contact the status mark. They draw
//  `ShareRecipients` values and open nothing, so the picker needs none of what the contacts tab's row carries
//  (pairing glyph, card countdown, draft mark; the fingerprint only when the setting is on).
//

import SwiftUI

struct ContactChoiceRow: View {
    let choice: ShareRecipients.ContactChoice
    let showFingerprint: Bool

    private var fullName: String {
        [self.choice.givenName, self.choice.familyName].filter { !$0.isEmpty }.joined(separator: " ")
    }

    var body: some View {
        HStack(spacing: 14) {
            SwiftUI.Group {
                if let data = self.choice.avatar, let image = UIImage(data: data) {
                    Image(uiImage: image).resizable().scaledToFill()
                } else {
                    ZStack {
                        avatarGradientV2(for: self.choice.identifier)

                        Text(self.fullName.initials)
                            .font(.system(size: 15, weight: .semibold, design: .rounded))
                            .foregroundStyle(.white)
                    }
                }
            }
            .frame(width: 44, height: 44)
            .clipShape(Circle())

            VStack(alignment: .leading, spacing: 4) {
                (Text(self.choice.givenName.isEmpty ? "" : self.choice.givenName + " ")
                    .fontWeight(.regular)
                + Text(self.choice.familyName)
                    .fontWeight(.semibold))
                    .font(.body)
                    .lineLimit(1)

                HStack(spacing: 6) {
                    Circle()
                        .fill(self.choice.status.color)
                        .frame(width: 6, height: 6)

                    if self.showFingerprint, let fingerprint = self.choice.fingerprint {
                        Text(fingerprint)
                            .font(.system(size: 10, weight: .regular, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
            }

            Spacer()
        }
        .padding(.vertical, 3)
    }
}

struct GroupChoiceRow: View {
    let choice: ShareRecipients.GroupChoice

    var body: some View {
        HStack(spacing: 14) {
            ZStack {
                avatarGradientV2(for: self.choice.id.uuidString)

                Text(self.choice.name.initials)
                    .font(.system(size: 15, weight: .semibold, design: .rounded))
                    .foregroundStyle(.white)
            }
            .frame(width: 44, height: 44)
            .clipShape(Circle())

            Text(self.choice.name)
                .font(.body.weight(.semibold))
                .lineLimit(1)

            Spacer()
        }
        .padding(.vertical, 3)
    }
}
